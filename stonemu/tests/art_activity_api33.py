"""Exercise real Activity, resources, PackageManager and saved state on Android 13 ART."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from ..cli import main as cli
from ..errors import ArtifactError
from .art_apk_fixture import build_java_apk


MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="stonemu.activity" android:versionCode="7" android:versionName="1.2">
    <uses-sdk android:minSdkVersion="23" android:targetSdkVersion="33"/>
    <uses-permission android:name="android.permission.INTERNET"/>
    <uses-permission android:name="android.permission.RECORD_AUDIO"/>
    <application android:name=".SmokeApplication" android:theme="@android:style/Theme.Material.Light.NoActionBar" android:label="Fixture">
        <meta-data android:name="marker" android:value="application"/>
        <activity android:name=".Main" android:exported="false">
            <meta-data android:name="marker" android:value="component"/>
        </activity>
        <activity-alias android:name=".Launcher" android:targetActivity=".Main" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity-alias>
    </application>
</manifest>
"""

JAVA = {
    "SmokeApplication.java": """package stonemu.activity;
import android.app.Application;
import android.app.Activity;
import android.os.Bundle;

public final class SmokeApplication extends Application {
    static int creates, destroys;
    @Override public void onCreate() {
        super.onCreate();
        registerActivityLifecycleCallbacks(new ActivityLifecycleCallbacks() {
            public void onActivityCreated(Activity a, Bundle b) { creates++; }
            public void onActivityStarted(Activity a) {}
            public void onActivityResumed(Activity a) {}
            public void onActivityPaused(Activity a) {}
            public void onActivityStopped(Activity a) {}
            public void onActivitySaveInstanceState(Activity a, Bundle b) {}
            public void onActivityDestroyed(Activity a) { destroys++; }
        });
    }
}
""",
    "Main.java": """package stonemu.activity;
import android.app.Activity;
import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.os.Looper;
import android.os.Process;
import android.os.UserManager;
import android.util.DisplayMetrics;
import android.view.View;

public final class Main extends Activity {
    static StringBuilder trace = new StringBuilder();
    private static void check(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        trace.append('C');
        check(getApplicationContext() instanceof SmokeApplication, "application context");
        check(Looper.myLooper() == Looper.getMainLooper(), "main Looper");
        check(getIntent().getComponent().getClassName().equals("stonemu.activity.Launcher"), "launcher alias");
        check(getTaskId() > 0 && isTaskRoot(), "activity task");
        setRequestedOrientation(ActivityInfo.SCREEN_ORIENTATION_PORTRAIT);
        check(getRequestedOrientation() == ActivityInfo.SCREEN_ORIENTATION_PORTRAIT, "orientation");
        DisplayMetrics metrics = new DisplayMetrics();
        getWindowManager().getDefaultDisplay().getMetrics(metrics);
        check(metrics.widthPixels == 1080 && metrics.heightPixels == 1920 && metrics.densityDpi == 420, "display profile");
        PackageManager pm = getPackageManager();
        try {
            ApplicationInfo app = pm.getApplicationInfo(getPackageName(), PackageManager.GET_META_DATA);
            check(app.uid == Process.myUid() && "application".equals(app.metaData.getString("marker")), "ApplicationInfo");
            check(pm.getApplicationInfo(getPackageName(), 0).metaData == null, "metadata flag");
            PackageInfo pkg = pm.getPackageInfo(getPackageName(), PackageManager.GET_ACTIVITIES | PackageManager.GET_PERMISSIONS);
            check(pkg.getLongVersionCode() == 7 && "1.2".equals(pkg.versionName) && pkg.activities.length == 2, "PackageInfo");
            check(pkg.requestedPermissions.length == 2 && pkg.requestedPermissionsFlags[0] == 2, "permissions parcel");
            ActivityInfo info = pm.getActivityInfo(new ComponentName(this, Main.class), PackageManager.GET_META_DATA);
            check("component".equals(info.metaData.getString("marker")), "ActivityInfo metadata");
            Intent launcher = pm.getLaunchIntentForPackage(getPackageName());
            check(launcher != null && launcher.getComponent().getClassName().equals("stonemu.activity.Launcher"), "intent resolution");
            check(pm.getPackageUid(getPackageName(), 0) == Process.myUid(), "package uid");
            check(pm.getInstalledPackages(0).size() == 1, "installed package list");
            check(pm.getInstalledApplications(0).size() == 1, "installed application list");
            check(pm.queryIntentActivities(new Intent(Intent.ACTION_MAIN)
                    .addCategory(Intent.CATEGORY_LAUNCHER), 0).size() == 1, "resolved Activity list");
            check(pm.checkPermission("android.permission.INTERNET", getPackageName()) == PackageManager.PERMISSION_GRANTED, "normal permission");
            check(checkSelfPermission("android.permission.RECORD_AUDIO") == PackageManager.PERMISSION_DENIED, "runtime permission");
            check(getSystemService(UserManager.class).getUserRestrictions().isEmpty(), "user restriction Bundle");
        } catch (PackageManager.NameNotFoundException e) { throw new AssertionError(e); }
        check(getResources().getInteger(getResources().getIdentifier("marker", "integer", getPackageName())) == 42, "resources");
        View content = new View(this);
        content.setId(12345);
        setContentView(content);
        check(findViewById(12345) == content && getTheme() != null, "headless content view");
    }
    @Override protected void onStart() { super.onStart(); trace.append('S'); }
    @Override protected void onPostCreate(Bundle state) { super.onPostCreate(state); trace.append('O'); }
    @Override protected void onResume() { super.onResume(); trace.append('R'); }
    @Override protected void onPause() { super.onPause(); trace.append('P'); }
    @Override protected void onStop() { super.onStop(); trace.append('T'); }
    @Override protected void onRestart() { super.onRestart(); trace.append('N'); }
    @Override protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state); state.putInt("marker", 73); trace.append('V');
    }
    @Override protected void onRestoreInstanceState(Bundle state) {
        super.onRestoreInstanceState(state); check(state.getInt("marker") == 73, "saved state"); trace.append('Q');
    }
    @Override protected void onDestroy() { super.onDestroy(); trace.append('D'); }
    public static int verify() {
        check(trace.toString().equals("CSORPTVNSRPTVDCSQORPTD"), "lifecycle: " + trace);
        check(SmokeApplication.creates == 2 && SmokeApplication.destroys == 2, "Application lifecycle callbacks");
        return 42;
    }
}
""",
}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--android-jar", type=Path, required=True)
    parser.add_argument("--build-tools", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        apk = build_java_apk(args.directory, args.android_jar, args.build_tools, sources=JAVA, manifest=MANIFEST,
                             resources={"values/values.xml": '<resources><integer name="marker">42</integer></resources>'})
        report = args.directory / "report.json"
        status = cli(["run", str(apk), "--headless", "--bundle", str(args.bundle), "--workspace",
                      str(args.directory / "workspace"), "--activity-action", "restart", "--activity-action", "recreate",
                      "--activity-action", "destroy", "--entry", "stonemu.activity.Main#verify", "--expect", "42",
                      "--timeout", "240", "--report", str(report), "--quiet"])
        if status:
            return status
        result = json.loads(report.read_bytes())
        activity = result["activity"]
        if activity["stage"] != "destroyed" or activity["restorations"] != 1 or not activity["saved_state_bytes"]:
            raise ArtifactError("unexpected Activity lifecycle report")
        calls = {(row["service"], row["method"]) for row in result["binder"] if row["kind"] == "binder-system-call"}
        required = {("package", "getActivityInfo"), ("package", "queryIntentActivities"), ("display", "getDisplayInfo"),
                    ("activity_task", "getActivityClientController"), ("activity_client", "activityStopped"),
                    ("activity_client", "activityDestroyed")}
        if not required <= calls:
            raise ArtifactError("Activity regression is missing system service transactions")
        return 0
    except (ArtifactError, OSError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
