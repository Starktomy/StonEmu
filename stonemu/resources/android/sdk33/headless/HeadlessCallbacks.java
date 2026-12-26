package stonemu.runtime;

import android.app.Activity;
import android.app.Application;
import android.os.Bundle;
import java.util.WeakHashMap;

/** Keeps the original ActivityThread lifecycle usable without a window surface. */
public final class HeadlessCallbacks implements Application.ActivityLifecycleCallbacks {
    private final WeakHashMap<Activity, Boolean> hidden = new WeakHashMap<>();

    @Override public void onActivityPreResumed(Activity activity) {
        if (hidden.remove(activity) != null) activity.setVisible(true);
    }

    @Override public void onActivityPostResumed(Activity activity) {
        if (!activity.isFinishing()) {
            activity.setVisible(false);
            hidden.put(activity, Boolean.TRUE);
        }
    }

    @Override public void onActivityCreated(Activity activity, Bundle state) {}
    @Override public void onActivityStarted(Activity activity) {}
    @Override public void onActivityResumed(Activity activity) {}
    @Override public void onActivityPaused(Activity activity) {}
    @Override public void onActivityStopped(Activity activity) {}
    @Override public void onActivitySaveInstanceState(Activity activity, Bundle state) {}
    @Override public void onActivityDestroyed(Activity activity) { hidden.remove(activity); }
}
