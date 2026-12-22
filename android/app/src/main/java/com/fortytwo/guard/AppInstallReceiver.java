package com.fortytwo.guard;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.net.Uri;

/**
 * Records a permission-review summary when a new third-party app is installed.
 * It does not block, uninstall, or label apps as malware.
 */
public class AppInstallReceiver extends BroadcastReceiver {
    static final String PREFS = "42guard_security";
    static final String KEY_LAST_INSTALL = "last_install_review";

    @Override public void onReceive(Context context, Intent intent) {
        if (intent == null || !Intent.ACTION_PACKAGE_ADDED.equals(intent.getAction())) return;
        if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return;

        Uri data = intent.getData();
        if (data == null) return;
        String packageName = data.getSchemeSpecificPart();
        if (packageName == null || packageName.equals(context.getPackageName())) return;

        PackageManager manager = context.getPackageManager();
        try {
            PackageInfo info = manager.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS);
            if (info.applicationInfo == null) return;
            CharSequence label = info.applicationInfo.loadLabel(manager);
            AppRiskAnalyzer.Assessment assessment =
                AppRiskAnalyzer.analyze(info.requestedPermissions);
            String summary = InstallReviewSummary.format(
                label == null ? packageName : label.toString(), packageName, assessment);
            SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
            prefs.edit().putString(KEY_LAST_INSTALL, summary).apply();
        } catch (PackageManager.NameNotFoundException ignored) {
            // The app may have been removed before the package broadcast was processed.
        } catch (RuntimeException ignored) {
            // Keep package-install handling defensive; never interfere with installation.
        }
    }
}
