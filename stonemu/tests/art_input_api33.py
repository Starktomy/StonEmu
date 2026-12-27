"""Verify native InputPublisher delivery into a real Android 13 Activity window."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from ..errors import ArtifactError
from ..io import write_json
from ..runtime.art import prepare, probe
from .art_apk_fixture import build_java_apk


TAG = "StonemuNativeInput"
MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="stonemu.input">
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

JAVA = """package stonemu.input;
import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.view.Choreographer;
import android.view.View;

public final class Main extends Activity {
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        View content = new View(this);
        content.getViewTreeObserver().addOnTouchModeChangeListener(inTouchMode ->
                Log.i("StonemuNativeInput", inTouchMode ? "touch-true" : "touch-false"));
        setContentView(content);
    }

    @Override protected void onResume() {
        super.onResume();
        Choreographer.getInstance().postFrameCallback(time -> Log.i("StonemuNativeInput", "frame"));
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
        apk = build_java_apk(args.directory, args.android_jar, args.build_tools,
                             sources={"Main.java": JAVA}, manifest=MANIFEST)
        workspace = args.directory / "workspace"
        prepare(workspace, args.bundle, apk=apk)

        def inject(android, _jni, _loader, result):
            windows = android.system_services.windows
            pool = android.system_services.input_pools.get(android.pid)
            result["input_injection"] = {
                "native_producers": len(pool.producers) if pool is not None else 0,
                "touch_true": windows.publish_touch_mode(101, 1, True),
            }

        result = probe(workspace, start_application=True, activity="auto", loop_ms=1000,
                       timeout=240, instructions=2_000_000_000, _after_start=inject)
        write_json(args.directory / "report.json", result)
        events = [row["message"] for row in result.get("logcat", []) if row.get("tag") == TAG]
        published = [row for row in result.get("binder", []) if row.get("kind") == "input-publisher"]
        injection = result.get("input_injection", {})
        summary = {
            "ok": bool(result.get("ok") and injection.get("native_producers", 0) > 0
                       and result.get("native_events", {}).get("input") == "InputPublisher"
                       and injection.get("touch_true") == 1
                       and len(published) == 1 and "touch-true" in events),
            "events": events,
            "input_injection": injection,
            "published": published,
        }
        write_json(args.directory / "acceptance.json", summary)
        print(json.dumps(summary, indent=2))
        return 0 if summary["ok"] else 1
    except (ArtifactError, OSError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
