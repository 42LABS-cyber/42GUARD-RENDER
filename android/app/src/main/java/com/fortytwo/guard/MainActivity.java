package com.fortytwo.guard;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.VpnService;
import android.os.Bundle;
import android.view.Gravity;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

public class MainActivity extends Activity {
    private LinearLayout content;
    private TextView scanResults;
    private EditText linkInput;
    private TextView linkResults;

    private static final class AppFinding {
        final String name;
        final String packageName;
        final AppRiskAnalyzer.Assessment assessment;

        AppFinding(String name, String packageName, AppRiskAnalyzer.Assessment assessment) {
            this.name = name;
            this.packageName = packageName;
            this.assessment = assessment;
        }
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().setStatusBarColor(Color.rgb(7, 10, 18));
        getWindow().setNavigationBarColor(Color.rgb(7, 10, 18));

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(28, 36, 28, 36);
        content.setBackgroundColor(Color.rgb(7, 10, 18));
        scroll.addView(content);
        setContentView(scroll);

        TextView brand = text("42GUARD", 30, Color.rgb(75, 220, 255));
        brand.setGravity(Gravity.CENTER_HORIZONTAL);
        content.addView(brand);
        TextView subtitle = text("MOBILE SECURITY CENTRE", 13, Color.LTGRAY);
        subtitle.setGravity(Gravity.CENTER_HORIZONTAL);
        content.addView(subtitle);

        addSection("PROTECTION STATUS");
        addCard("NETWORK SHIELD PAUSED",
            "The DNS protection engine is being rebuilt after an internet-connectivity issue. " +
            "Your normal internet connection is not routed through 42GUARD in this version.");
        Button stop = button("DISCONNECT ANY 42GUARD VPN");
        stop.setOnClickListener(v -> {
            stopService(new Intent(this, GuardVpnService.class));
            VpnService.prepare(this);
            showMessage("42GUARD VPN stop requested. Check Android Settings > VPN if a key icon remains.");
        });
        content.addView(stop);

        addSection("DEVICE SECURITY");
        addCard("APP PERMISSION CHECK",
            "Review installed apps for combinations of powerful permissions. A warning is a reason to inspect an app, not proof that it is malicious.");
        Button scan = button("SCAN INSTALLED APPS");
        scan.setOnClickListener(v -> scanInstalledApps());
        content.addView(scan);
        scanResults = text("No scan has been run yet.", 14, Color.WHITE);
        scanResults.setPadding(0, 18, 0, 24);
        content.addView(scanResults);

        String lastInstall = getSharedPreferences(AppInstallReceiver.PREFS, MODE_PRIVATE)
            .getString(AppInstallReceiver.KEY_LAST_INSTALL, null);
        addSection("NEW APP MONITOR");
        addCard("AUTOMATIC INSTALL REVIEW",
            "When a new app is installed, 42GUARD records a permission-risk summary. It does not block or remove apps.");
        if (lastInstall != null && !lastInstall.isEmpty()) addCard("MOST RECENT INSTALL EVENT", lastInstall);
        else addCard("NO RECENT INSTALL EVENT", "New app installs will appear here after Android sends the install event.");

        addSection("SUSPICIOUS LINK CHECK");
        addCard("OFFLINE LINK REVIEW",
            "Check a link for common warning signs such as misleading address formats, plain HTTP and raw IP addresses. This is a heuristic check, not a live threat-intelligence verdict.");
        linkInput = new EditText(this);
        linkInput.setSingleLine(true);
        linkInput.setTextColor(Color.WHITE);
        linkInput.setHintTextColor(Color.LTGRAY);
        linkInput.setHint("Paste a website link here");
        linkInput.setInputType(android.text.InputType.TYPE_CLASS_TEXT |
            android.text.InputType.TYPE_TEXT_VARIATION_URI);
        content.addView(linkInput);
        Button checkLink = button("CHECK LINK");
        checkLink.setOnClickListener(v -> checkLink());
        content.addView(checkLink);
        linkResults = text("No link checked yet.", 14, Color.WHITE);
        linkResults.setPadding(0, 14, 0, 20);
        content.addView(linkResults);

        addSection("COMING IN LATER SECURITY UPDATES");
        addCard("WEB & SCAM PROTECTION", "Check suspicious links and block confirmed phishing domains.");
        addCard("PRIVACY & IDENTITY", "Breach alerts and safer account checks.");
        addCard("ANTI-THEFT & APP LOCK", "Optional device recovery and local app privacy controls.");
    }

    private void checkLink() {
        LinkRiskAnalyzer.Assessment assessment =
            LinkRiskAnalyzer.analyze(linkInput.getText().toString());
        StringBuilder result = new StringBuilder();
        result.append(assessment.getLevel()).append(" — LINK REVIEW");
        if (assessment.getReasons().isEmpty()) {
            result.append("\nNo obvious format warning was detected. This does not prove the website is safe.");
        } else {
            for (String reason : assessment.getReasons()) result.append("\n• ").append(reason);
            result.append("\n\nDo not enter passwords or payment details unless you independently trust the destination.");
        }
        linkResults.setText(result.toString());
    }

    private void scanInstalledApps() {
        scanResults.setText("Scanning installed user apps…");
        try {
            PackageManager manager = getPackageManager();
            List<PackageInfo> packages = manager.getInstalledPackages(PackageManager.GET_PERMISSIONS);
            List<AppFinding> findings = new ArrayList<>();
            int scanned = 0;
            int review = 0;
            int high = 0;

            for (PackageInfo info : packages) {
                if (info.applicationInfo == null || getPackageName().equals(info.packageName)) continue;
                if ((info.applicationInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0) continue;
                scanned++;
                AppRiskAnalyzer.Assessment assessment =
                    AppRiskAnalyzer.analyze(info.requestedPermissions);
                if (assessment.getLevel() == AppRiskAnalyzer.Level.HIGH) high++;
                else if (assessment.getLevel() == AppRiskAnalyzer.Level.REVIEW) review++;
                CharSequence label = info.applicationInfo.loadLabel(manager);
                findings.add(new AppFinding(label == null ? info.packageName : label.toString(),
                    info.packageName, assessment));
            }

            Collections.sort(findings, new Comparator<AppFinding>() {
                @Override public int compare(AppFinding a, AppFinding b) {
                    return b.assessment.getScore() - a.assessment.getScore();
                }
            });

            StringBuilder report = new StringBuilder();
            report.append("SCAN COMPLETE\n")
                .append("Apps checked: ").append(scanned).append("\n")
                .append("High-priority reviews: ").append(high).append("\n")
                .append("Needs review: ").append(review).append("\n")
                .append("No obvious permission flags: ")
                .append(Math.max(0, scanned - high - review)).append("\n\n");

            int shown = 0;
            for (AppFinding finding : findings) {
                if (finding.assessment.getLevel() == AppRiskAnalyzer.Level.LOW) continue;
                report.append(finding.assessment.getLevel() == AppRiskAnalyzer.Level.HIGH
                    ? "HIGH REVIEW PRIORITY" : "NEEDS REVIEW");
                report.append("\n").append(finding.name).append("\n")
                    .append(finding.packageName).append("\n");
                for (String reason : finding.assessment.getReasons()) {
                    report.append("• ").append(reason).append("\n");
                }
                report.append("\n");
                shown++;
                if (shown >= 25) break;
            }
            if (shown == 0) report.append("No apps triggered the current permission review rules. This is not a malware-clean certification.");
            else if (findings.size() > shown) report.append("Only the first 25 flagged apps are shown.");
            scanResults.setText(report.toString());
        } catch (Exception error) {
            scanResults.setText("Scan could not complete: " + error.getClass().getSimpleName() +
                ". Check app permissions and try again.");
        }
    }

    private void addSection(String label) {
        TextView heading = text(label, 13, Color.rgb(75, 220, 255));
        heading.setPadding(0, 28, 0, 10);
        content.addView(heading);
    }

    private void addCard(String heading, String body) {
        TextView card = text(heading + "\n" + body, 15, Color.WHITE);
        card.setPadding(18, 18, 18, 18);
        card.setBackgroundColor(Color.rgb(20, 28, 43));
        content.addView(card);
    }

    private Button button(String label) {
        Button button = new Button(this);
        button.setText(label);
        button.setTextColor(Color.WHITE);
        button.setBackgroundTintList(android.content.res.ColorStateList.valueOf(Color.rgb(0, 130, 170)));
        return button;
    }

    private TextView text(String value, int size, int color) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextSize(size);
        view.setTextColor(color);
        return view;
    }

    private void showMessage(String value) {
        scanResults.setText(value);
    }
}
