"""Run an APK that navigates, binds a remote AIDL service and returns a result."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from ..errors import ArtifactError
from ..io import write_json
from .art_apk_fixture import build_java_apk


TAG = "StonemuAcceptance"
MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="stonemu.acceptance">
    <uses-sdk android:minSdkVersion="28" android:targetSdkVersion="33"/>
    <application android:label="StonEMU acceptance" android:allowBackup="false"
                 android:theme="@android:style/Theme.Material.Light.NoActionBar">
        <activity android:name=".LauncherActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
        <activity android:name=".DetailActivity" android:exported="false"/>
        <service android:name=".RemoteProbeService" android:process=":remote" android:exported="false"/>
    </application>
</manifest>
"""

AIDL = {"stonemu/acceptance/IRemoteProbe.aidl": """package stonemu.acceptance;
interface IRemoteProbe {
    int[] evaluate(int value);
}
"""}

SOURCES = {
    "Scenario.java": """package stonemu.acceptance;
import android.os.Looper;
import android.util.Log;

final class Scenario {
    static final String VALUE = "value";
    static final String CALLER_PID = "caller_pid";

    static void step(String name) { Log.i("StonemuAcceptance", name); }
    static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
    static void requireMainThread() {
        Looper current = Looper.myLooper();
        require(current != null && current == Looper.getMainLooper(), "callback must run on the main Looper");
    }
}
""",
    "LauncherActivity.java": """package stonemu.acceptance;
import android.app.Activity;
import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.os.Handler;
import android.os.Looper;
import android.os.Process;
import android.os.SystemClock;
import android.view.Choreographer;
import android.view.View;
import static stonemu.acceptance.Scenario.*;

public final class LauncherActivity extends Activity {
    private static final int REQUEST = 7;
    private static final long DELAY_MS = 100;
    private boolean launched;
    private boolean returned;

    @Override protected void onResume() {
        super.onResume();
        requireMainThread();
        try {
            PackageManager manager = getPackageManager();
            ActivityInfo activityInfo = manager.getActivityInfo(getComponentName(), 0);
            require(LauncherActivity.class.getName().equals(activityInfo.name), "wrong ActivityInfo");
            ServiceInfo serviceInfo = manager.getServiceInfo(
                    new ComponentName(this, RemoteProbeService.class), 0);
            require(RemoteProbeService.class.getName().equals(serviceInfo.name), "wrong ServiceInfo");
            require((getPackageName() + ":remote").equals(serviceInfo.processName), "wrong Service process");
            PackageInfo packageInfo = manager.getPackageInfo(getPackageName(), PackageManager.GET_ACTIVITIES);
            require(packageInfo.applicationInfo.packageName.equals(getPackageName()), "wrong ApplicationInfo");
            require(packageInfo.activities != null && packageInfo.activities.length == 2,
                    "wrong PackageManager Activity list");
        } catch (PackageManager.NameNotFoundException failure) {
            throw new AssertionError(failure);
        }
        if (returned) {
            step("launcher-returned");
            finish();
            return;
        }
        if (launched) return;
        launched = true;
        step("launcher-resumed");
        Choreographer.getInstance().postFrameCallback(frameTimeNanos -> {
            requireMainThread();
            require(frameTimeNanos > 0 && frameTimeNanos <= System.nanoTime(), "invalid frame timestamp");
            step("launcher-frame");
            launchDetailAfterDelay();
        });
    }

    private void launchDetailAfterDelay() {
        long scheduledAt = SystemClock.uptimeMillis();
        Handler handler = new Handler(Looper.getMainLooper());
        require(handler.postDelayed(() -> {
            requireMainThread();
            require(SystemClock.uptimeMillis() - scheduledAt >= DELAY_MS, "message ran before its deadline");
            View decor = getWindow().getDecorView();
            require(decor.isAttachedToWindow() && decor.isLaidOut() && decor.getWidth() > 0,
                    "launcher window was not attached and laid out");
            step("delay-fired");
            Intent detail = new Intent(this, DetailActivity.class)
                    .putExtra(VALUE, 21).putExtra(CALLER_PID, Process.myPid());
            startActivityForResult(detail, REQUEST);
        }, DELAY_MS), "main Looper rejected the delayed message");
        step("delay-posted");
    }

    @Override protected void onPause() {
        super.onPause();
        if (!returned) step("launcher-paused");
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        requireMainThread();
        require(request == REQUEST && result == RESULT_OK && data != null
                && data.getIntExtra(VALUE, -1) == 42, "wrong Activity result");
        returned = true;
        step("launcher-result-42");
    }
}
""",
    "DetailActivity.java": """package stonemu.acceptance;
import android.app.Activity;
import android.content.ComponentName;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Bundle;
import android.os.IBinder;
import android.os.Process;
import android.os.RemoteException;
import static stonemu.acceptance.Scenario.*;

public final class DetailActivity extends Activity {
    private int value;
    private boolean bound;
    private final ServiceConnection connection = new ServiceConnection() {
        @Override public void onServiceConnected(ComponentName name, IBinder binder) {
            requireMainThread();
            require(name.getClassName().equals(RemoteProbeService.class.getName()), "wrong Service component");
            step("service-connected");
            try {
                int[] reply = IRemoteProbe.Stub.asInterface(binder).evaluate(value);
                require(reply != null && reply.length == 5 && reply[0] == 42, "wrong AIDL result");
                require(reply[1] > 0 && reply[1] != Process.myPid() && reply[2] == Process.myUid(),
                        "service must run in a separate process under the same application UID");
                require(reply[3] == Process.myPid() && reply[4] == Process.myUid(), "wrong Binder caller identity");
                setResult(RESULT_OK, new Intent().putExtra(VALUE, reply[0]));
                step("detail-result-42");
                finish();
            } catch (RemoteException failure) {
                throw new AssertionError("remote AIDL call failed", failure);
            }
        }
        @Override public void onServiceDisconnected(ComponentName name) {
            throw new AssertionError("remote service disconnected before the result");
        }
        @Override public void onNullBinding(ComponentName name) {
            throw new AssertionError("remote service published a null binder");
        }
    };

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        requireMainThread();
        value = getIntent().getIntExtra(VALUE, -1);
        require(value == 21 && getIntent().getIntExtra(CALLER_PID, -1) == Process.myPid(), "wrong Intent data or process");
        step("detail-created");
    }

    @Override protected void onResume() {
        super.onResume();
        if (bound) return;
        step("detail-resumed");
        step("bind-requested");
        bound = bindService(new Intent(this, RemoteProbeService.class), connection, BIND_AUTO_CREATE);
        require(bound, "bindService rejected the declared remote service");
    }

    @Override protected void onDestroy() {
        if (bound) unbindService(connection);
        super.onDestroy();
    }
}
""",
    "RemoteProbeService.java": """package stonemu.acceptance;
import android.app.Application;
import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;
import android.os.Process;
import static stonemu.acceptance.Scenario.*;

public final class RemoteProbeService extends Service {
    private final IRemoteProbe.Stub endpoint = new IRemoteProbe.Stub() {
        @Override public int[] evaluate(int value) {
            int pid = Process.myPid(), uid = Process.myUid();
            int callerPid = Binder.getCallingPid(), callerUid = Binder.getCallingUid();
            require(value == 21 && callerPid > 0 && callerPid != pid && callerUid == uid, "wrong remote caller");
            step("aidl-call");
            return new int[] {value * 2, pid, uid, callerPid, callerUid};
        }
    };

    @Override public void onCreate() {
        super.onCreate();
        requireMainThread();
        require((getPackageName() + ":remote").equals(Application.getProcessName()), "wrong service process name");
        step("service-created");
    }

    @Override public IBinder onBind(Intent intent) {
        requireMainThread();
        step("service-bound");
        return endpoint;
    }
}
""",
}

# Per-process log order remains meaningful even if logs are collected separately.
STEPS = (
    ("launcher-resumed", "main"), ("launcher-frame", "main"), ("delay-posted", "main"),
    ("delay-fired", "main"), ("launcher-paused", "main"),
    ("detail-created", "main"), ("detail-resumed", "main"), ("bind-requested", "main"),
    ("service-created", "remote"), ("service-bound", "remote"), ("service-connected", "main"), ("aidl-call", "remote"),
    ("detail-result-42", "main"), ("launcher-result-42", "main"), ("launcher-returned", "main"),
)
NATIVE_WINDOW_BINDINGS = {
    ("_ZN7android12InputChannel14readFromParcelEPKNS_6ParcelE", "libinput.so"),
    ("_ZN7android22DisplayEventDispatcher13scheduleVsyncEv", "libgui.so"),
}


def assess(report, status):
    rows = [row for row in report.get("logcat", []) if row.get("tag") == TAG]
    observed = {row["message"]: row["pid"] for row in rows}
    next_event = next((name for name, _ in STEPS if name not in observed), None)
    summary = {"ok": False, "runner_exit_code": status, "events": observed, "expected_next": next_event}
    if status or not report.get("ok"):
        summary["error"] = report.get("java_exception_text") or report.get("error") or "stonemu run failed"
    elif any(row.get("tag") == "MessageQueue" and row.get("message", "").startswith("IdleHandler threw exception")
             for row in report.get("logcat", [])):
        summary["error"] = "an exception escaped a Framework Looper idle callback"
    elif next_event:
        summary["error"] = "APK run ended before the scenario completed"
    else:
        main, remote = observed["launcher-resumed"], observed["service-created"]
        if main <= 0 or remote <= 0 or main == remote or len(rows) != len(STEPS):
            summary["error"] = "expected one launcher process and one distinct service process, with each event reported once"
            return summary
        for role, pid in (("main", main), ("remote", remote)):
            actual = [row["message"] for row in rows if row["pid"] == pid]
            expected = [name for name, owner in STEPS if owner == role]
            if actual != expected:
                summary["error"] = f"unexpected {role} process event order"
                return summary
        binder = report.get("binder", [])
        bindings = {(row.get("name"), row.get("provider")) for row in report.get("loader", {}).get("bindings", [])
                    if row.get("image") == "libandroid_runtime.so"}
        if not any(row.get("kind") == "binder-transaction" and row.get("sender_pid") == main
                   and row.get("target_pid") == remote and row.get("code") == 1 and row.get("oneway") is False
                   for row in binder):
            summary["error"] = "missing synchronous cross-process AIDL transaction"
        elif sum(row.get("kind") == "binder-fd-transfer" and row.get("descriptor") == "android.view.IWindowSession"
                 and row.get("target_pid") == main and row.get("count") == 1 and row.get("reply") is True
                 for row in binder) != 2:
            summary["error"] = "expected one native InputChannel descriptor per Activity window"
        elif sum(row.get("kind") == "binder-system-call" and row.get("service") == "window_session"
                 and row.get("method") == "remove" and row.get("pid") == main for row in binder) != 2:
            summary["error"] = "both Activity windows must be removed through IWindowSession"
        elif not NATIVE_WINDOW_BINDINGS <= bindings:
            summary["error"] = "missing original libinput or libgui bindings in libandroid_runtime"
        elif (report.get("package_parser", {}).get("engine") != "android.content.pm.PackageParser"
              or report["package_parser"].get("package") != "stonemu.acceptance"
              or report["package_parser"].get("activities") != ["stonemu.acceptance.LauncherActivity",
                                                                    "stonemu.acceptance.DetailActivity"]
              or report["package_parser"].get("services") != ["stonemu.acceptance.RemoteProbeService"]
              or report["package_parser"].get("target_sdk") != 33):
            summary["error"] = "PackageParser did not produce the declared APK components"
        elif (len(report.get("activities", [])) != 2 or any(row.get("stage") != "destroyed" for row in report["activities"])
              or len(report.get("services", [])) != 1 or report["services"][0].get("stage") != "destroyed"):
            summary["error"] = "expected the two Activities and the bound Service to finish destruction"
        else:
            summary.update(ok=True, main_pid=main, remote_pid=remote, value=42)
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="new directory for the APK and reports")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--bundle", type=Path, help="override the installed Android 13 ARM64 ART runtime")
    mode.add_argument("--build-only", action="store_true", help="build the APK for a separate run")
    parser.add_argument("--android-jar", type=Path, required=True)
    parser.add_argument("--build-tools", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        apk = build_java_apk(args.directory, args.android_jar, args.build_tools, sources=SOURCES,
                             manifest=MANIFEST, aidl_sources=AIDL)
        if args.build_only:
            print(apk)
            return 0
        report = args.directory / "report.json"
        command = [sys.executable, "-m", "stonemu", "run", str(apk), "--headless", "--report", str(report), "--quiet"]
        if args.bundle is not None:
            command.extend(("--bundle", str(args.bundle)))
        status = subprocess.run(command, timeout=600, check=False).returncode
        if not report.is_file():
            raise ArtifactError(f"stonemu run exited with status {status} without a report")
        summary = assess(json.loads(report.read_bytes()), status)
        write_json(args.directory / "acceptance.json", summary)
        print(json.dumps(summary, indent=2))
        return 0 if summary["ok"] else 1
    except (ArtifactError, OSError, subprocess.SubprocessError, json.JSONDecodeError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
