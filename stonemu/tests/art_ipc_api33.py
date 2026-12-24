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
import android.os.Process;
import android.os.RemoteException;

public final class Entry {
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
                if (code != 101) return super.onTransact(code, data, reply, flags);
                if (Binder.getCallingPid() != 3000) throw new AssertionError("wrong caller pid");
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
            return out.readInt();
        } finally { in.recycle(); out.recycle(); }
    }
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
    <application/>
</manifest>"""
            apk = build_java_apk(args.directory / role, args.android_jar, args.build_tools,
                                 sources={"Entry.java": JAVA}, manifest=manifest)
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
        required = {(3000, 2000, 100, True), (3000, 2000, 101, False), (2000, 3000, 102, False)}
        if not required <= observed:
            raise ArtifactError("real-ART Binder regression is missing a cross-process transaction")
        return 0
    except (ArtifactError, OSError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
