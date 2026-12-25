"""Build and run a two-process Binder regression against an exported API 33 runtime."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from ..cli import main as cli
from ..errors import ArtifactError
from .art_apk_fixture import build_java_apk


JAVA = """package stonemu.ipc;
import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.os.RemoteException;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;

public final class Entry {
    private static void checkPeer(String name, int uid) {
        try {
            android.content.pm.PackageManager pm = IpcApplication.context.getPackageManager();
            if (pm.getApplicationInfo(name, 0).uid != uid || !name.equals(pm.getNameForUid(uid))) {
                throw new AssertionError("wrong peer package identity");
            }
        } catch (android.content.pm.PackageManager.NameNotFoundException e) { throw new AssertionError(e); }
    }
    public static IBinder create() {
        if (Process.myPid() != 2000 || Process.myUid() != 10000) throw new AssertionError("server identity");
        return new Binder() {
            private int count;
            @Override protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) throws RemoteException {
                if (Binder.getCallingUid() != 10001) throw new AssertionError("wrong caller uid");
                if (code == 100) {
                    count = data.readInt();
                    return true;
                }
                if (code == 103) {
                    ParcelFileDescriptor fd = data.readFileDescriptor();
                    try (ParcelFileDescriptor.AutoCloseInputStream stream = new ParcelFileDescriptor.AutoCloseInputStream(fd)) {
                        reply.writeInt(stream.read());
                        reply.writeFileDescriptor(fd.getFileDescriptor());
                        return true;
                    } catch (IOException e) { throw new AssertionError(e); }
                }
                if (code != 101) return super.onTransact(code, data, reply, flags);
                if (Binder.getCallingPid() != 3000) throw new AssertionError("wrong caller pid");
                checkPeer("stonemu.ipc.client", 10001);
                IBinder callback = data.readStrongBinder();
                Parcel in = Parcel.obtain(), out = Parcel.obtain();
                try {
                    in.writeInt(count);
                    if (!callback.transact(102, in, out, 0)) throw new AssertionError("callback rejected");
                    reply.writeInt(out.readInt() + 1);
                    return true;
                } finally { in.recycle(); out.recycle(); }
            }
        };
    }
    public static int invoke(IBinder remote) throws RemoteException {
        if (Process.myPid() != 3000 || Process.myUid() != 10001 || !remote.isBinderAlive()) throw new AssertionError("client identity");
        checkPeer("stonemu.ipc.server", 10000);
        IBinder callback = new Binder() {
            @Override protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) {
                if (code != 102 || Binder.getCallingPid() != 2000 || Binder.getCallingUid() != 10000) throw new AssertionError("callback identity");
                reply.writeInt(data.readInt() * 2 + 1);
                return true;
            }
        };
        Parcel in = Parcel.obtain(), out = Parcel.obtain();
        try {
            in.writeInt(20);
            if (!remote.transact(100, in, null, IBinder.FLAG_ONEWAY)) throw new AssertionError("oneway rejected");
            in.setDataPosition(0); in.setDataSize(0);
            in.writeStrongBinder(callback);
            if (!remote.transact(101, in, out, 0)) throw new AssertionError("transaction rejected");
            int value = out.readInt();
            try {
                File file = new File(IpcApplication.context.getFilesDir(), "binder-fd");
                try (FileOutputStream stream = new FileOutputStream(file)) { stream.write(new byte[] {7, 8}); }
                ParcelFileDescriptor fd = ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY);
                try (ParcelFileDescriptor.AutoCloseInputStream original = new ParcelFileDescriptor.AutoCloseInputStream(fd)) {
                    in.setDataPosition(0); in.setDataSize(0);
                    out.setDataPosition(0); out.setDataSize(0);
                    in.writeFileDescriptor(fd.getFileDescriptor());
                    if (!remote.transact(103, in, out, 0) || out.readInt() != 7) throw new AssertionError("FD request");
                    try (ParcelFileDescriptor.AutoCloseInputStream returned = new ParcelFileDescriptor.AutoCloseInputStream(out.readFileDescriptor())) {
                        if (returned.read() != 8 || original.read() != -1) throw new AssertionError("shared FD offset");
                    }
                }
            } catch (IOException e) { throw new AssertionError(e); }
            return value;
        } finally { in.recycle(); out.recycle(); }
    }
}
"""

APPLICATION = """package stonemu.ipc;
public final class IpcApplication extends android.app.Application {
    static IpcApplication context;
    @Override public void onCreate() { super.onCreate(); context = this; }
}
"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="new directory for both APKs and the report")
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--android-jar", type=Path, required=True)
    parser.add_argument("--build-tools", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        args.directory.mkdir(parents=True, exist_ok=False)
        for role in ("server", "client"):
            manifest = f"""<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="stonemu.ipc.{role}">
    <uses-sdk android:minSdkVersion="23" android:targetSdkVersion="33"/>
    <application android:name="stonemu.ipc.IpcApplication"/>
</manifest>"""
            apk = build_java_apk(args.directory / role, args.android_jar, args.build_tools,
                                 sources={"Entry.java": JAVA, "IpcApplication.java": APPLICATION}, manifest=manifest)
            status = cli(["art-init", str(args.directory / (role + "-workspace")),
                          "--bundle", str(args.bundle), "--apk", str(apk)])
            if status:
                return status
        report = args.directory / "report.json"
        status = cli(["art-ipc", str(args.directory / "server-workspace"),
                      str(args.directory / "client-workspace"), "--service", "stonemu.test",
                      "--server-entry", "stonemu.ipc.Entry#create", "--client-entry", "stonemu.ipc.Entry#invoke",
                      "--expect", "42", "--timeout", "240", "--report", str(report), "--quiet"])
        if status:
            return status
        result = json.loads(report.read_bytes())
        observed = {(row["sender_pid"], row["target_pid"], row["code"], row["oneway"])
                    for row in result["binder"] if row["kind"] == "binder-transaction"}
        required = {(3000, 2000, 100, True), (3000, 2000, 101, False), (2000, 3000, 102, False), (3000, 2000, 103, False)}
        if not required <= observed:
            raise ArtifactError("real-ART Binder regression is missing a cross-process transaction")
        return 0
    except (ArtifactError, OSError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
