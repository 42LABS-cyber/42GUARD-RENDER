package com.fortytwo.guard;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

public class MainActivity extends Activity {
    private TextView status;
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(32, 48, 32, 32);
        TextView title = new TextView(this); title.setText("42GUARD  •  NETWORK PROTECTION"); title.setTextSize(22);
        status = new TextView(this); status.setText("DNS protection is currently off. Enable it to monitor domain lookups made by apps on this phone."); status.setTextSize(16);
        Button start = new Button(this); start.setText("ENABLE PROTECTION");
        Button stop = new Button(this); stop.setText("STOP PROTECTION");
        layout.addView(title); layout.addView(status); layout.addView(start); layout.addView(stop);
        setContentView(layout);
        start.setOnClickListener(v -> {
            Intent consent = VpnService.prepare(this);
            if (consent != null) startActivityForResult(consent, 42);
            else onActivityResult(42, RESULT_OK, null);
        });
        stop.setOnClickListener(v -> { stopService(new Intent(this, GuardVpnService.class)); status.setText("Protection stopped."); });
    }
    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == 42 && result == RESULT_OK) {
            Intent i = new Intent(this, GuardVpnService.class);
            i.setAction(GuardVpnService.ACTION_START);
            startForegroundService(i);
            status.setText("Protection requested. Android VPN indicator confirms when active.");
        }
    }
}
