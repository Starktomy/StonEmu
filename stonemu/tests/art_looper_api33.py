"""Exercise the device's Java and native Looper, including idle and thread wakeups."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from ..cli import main as cli
from ..errors import ArtifactError
from .art_apk_fixture import build_java_apk


MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="stonemu.nativeloop">
    <uses-sdk android:minSdkVersion="28" android:targetSdkVersion="33"/>
    <application android:theme="@android:style/Theme.Material.Light.NoActionBar">
        <activity android:name=".Main" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
    </application>
</manifest>"""

JAVA = """package stonemu.nativeloop;
import android.app.Activity;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Log;

public final class Main extends Activity {
    @Override protected void onResume() {
        super.onResume();
        Handler main = new Handler(Looper.getMainLooper());
        long start = SystemClock.uptimeMillis();
        Log.i("StonemuNativeLoop", "scheduled");
        Looper.myQueue().addIdleHandler(() -> { Log.i("StonemuNativeLoop", "idle"); return false; });
        HandlerThread worker = new HandlerThread("looper-waker");
        worker.start();
        new Handler(worker.getLooper()).postDelayed(() -> {
            if (SystemClock.uptimeMillis() - start < 35) throw new AssertionError("worker ran early");
            if (Looper.myLooper() == Looper.getMainLooper()) throw new AssertionError("worker is on main thread");
            main.post(() -> Log.i("StonemuNativeLoop", "worker-wake"));
            worker.quitSafely();
        }, 35);
        main.postDelayed(() -> {
            if (SystemClock.uptimeMillis() - start < 100) throw new AssertionError("main ran early");
            Log.i("StonemuNativeLoop", "delayed");
        }, 100);
    }
}"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--android-jar", type=Path, required=True)
    parser.add_argument("--build-tools", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        apk = build_java_apk(args.directory, args.android_jar, args.build_tools, sources={"Main.java": JAVA}, manifest=MANIFEST)
        report = args.directory / "report.json"
        status = cli(["run", str(apk), "--bundle", str(args.bundle), "--report", str(report), "--quiet"])
        if status:
            return status
        result = json.loads(report.read_bytes())
        events = [row for row in result["logcat"] if row.get("tag") == "StonemuNativeLoop"]
        if [row["message"] for row in events] != ["scheduled", "idle", "worker-wake", "delayed"]:
            raise ArtifactError("unexpected real-ART Looper event order")
        if any(row["pid"] != row["tid"] for row in events):
            raise ArtifactError("Looper callback ran outside the main thread")
        posted = events[0]["time_ns"]
        if events[2]["time_ns"] - posted < 35_000_000 or events[3]["time_ns"] - posted < 100_000_000:
            raise ArtifactError("native Looper delivered a message before its deadline")
        loop = result["main_loop"]
        if loop["stop_reason"] != "epoll_idle" or loop["returned"] or loop["elapsed_ns"] < 100_000_000:
            raise ArtifactError("unexpected native Looper idle boundary")
        if result.get("native_events", {}).get("vsync") != "DisplayEventReceiver+BitTube":
            raise ArtifactError("Looper regression used the Python Vsync fallback")
        waits = [int(row["args"][3], 16) & 0xFFFFFFFF for row in result["substitutions"] if row.get("number") == 22]
        # The first frame and worker wakeup can interrupt the main Looper's wait for the 100 ms message.
        if 35 not in waits or 0xFFFFFFFF not in waits or not any(35 < delay <= 100 for delay in waits):
            raise ArtifactError("real-ART Looper regression is missing native epoll waits")
        return 0
    except (ArtifactError, OSError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
