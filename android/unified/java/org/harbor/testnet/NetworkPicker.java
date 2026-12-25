package org.harbor.testnet;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Application;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** Explicit network chooser and per-process native-library selector. */
public final class NetworkPicker extends Activity {
    private static final int BLACK = Color.rgb(0, 0, 0);
    private static final int WHITE = Color.rgb(255, 255, 255);
    private static final int MUTED = Color.rgb(205, 205, 205);
    private static final int BUTTON = Color.rgb(28, 28, 28);
    private static final int WARNING = Color.rgb(255, 118, 118);
    private static final int BUTTON_HEIGHT_DP = 92;
    private static final int ICON_SIZE_DP = 64;

    private static String loadedProfile;

    /** Load exactly the library assigned to this isolated Android process. */
    public static synchronized void loadProfileLibrary() {
        String processName = Application.getProcessName();
        String profile = profileForProcess(processName);
        if (profile == null) {
            throw new IllegalStateException("No Harbor profile for process: " + processName);
        }
        if (loadedProfile != null) {
            if (!loadedProfile.equals(profile)) {
                throw new IllegalStateException(
                        "Harbor process already loaded " + loadedProfile + ", cannot load " + profile);
            }
            return;
        }
        System.loadLibrary("harbor_" + profile);
        loadedProfile = profile;
    }

    private static String profileForProcess(String processName) {
        if (processName == null || !processName.startsWith("org.harbor.wallet:")) {
            return null;
        }
        String suffix = processName.substring("org.harbor.wallet:".length());
        if (suffix.endsWith("_sync")) {
            suffix = suffix.substring(0, suffix.length() - "_sync".length());
        }
        if ("testnet4".equals(suffix)
                || "regtest".equals(suffix)
                || "signet".equals(suffix)
                || "mainnet".equals(suffix)) {
            return suffix;
        }
        return null;
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        Window window = getWindow();
        window.setStatusBarColor(BLACK);
        window.setNavigationBarColor(BLACK);

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(BLACK);

        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setGravity(Gravity.CENTER_HORIZONTAL);
        content.setPadding(dp(24), dp(40), dp(24), dp(28));
        scroll.addView(content);

        TextView title = new TextView(this);
        title.setText("Harbor");
        title.setTextColor(WHITE);
        title.setTextSize(30);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        title.setGravity(Gravity.CENTER);
        content.addView(title, fullWidth());

        TextView subtitle = new TextView(this);
        subtitle.setText("Choose a network profile");
        subtitle.setTextColor(MUTED);
        subtitle.setTextSize(16);
        subtitle.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams subtitleParams = fullWidth();
        subtitleParams.topMargin = dp(8);
        subtitleParams.bottomMargin = dp(28);
        content.addView(subtitle, subtitleParams);

        addNetworkButton(content, "Testnet4", "fruit_coins", Testnet4Activity.class);
        addNetworkButton(content, "Regtest", "fruit_settings", RegtestActivity.class);
        addNetworkButton(content, "Signet", "fruit_radio", SignetActivity.class);
        addMainnetButton(content);

        TextView warning = new TextView(this);
        warning.setText("Mainnet uses real bitcoin.");
        warning.setTextColor(WARNING);
        warning.setTextSize(14);
        warning.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams warningParams = fullWidth();
        warningParams.topMargin = dp(12);
        content.addView(warning, warningParams);

        setContentView(scroll);
    }

    private void addNetworkButton(
            LinearLayout parent,
            String label,
            String iconName,
            final Class<? extends Activity> activityClass) {
        Button button = createButton(label, iconName);
        button.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                openProfile(activityClass);
            }
        });
        parent.addView(button, buttonParams());
    }

    private void addMainnetButton(LinearLayout parent) {
        Button button = createButton("Mainnet", "fruit_alert");
        button.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                confirmMainnet();
            }
        });
        parent.addView(button, buttonParams());
    }

    private Button createButton(String label, String iconName) {
        Button button = new Button(this);
        button.setText(label);
        button.setTextColor(WHITE);
        button.setTextSize(18);
        button.setAllCaps(false);
        button.setGravity(Gravity.CENTER_VERTICAL | Gravity.START);
        button.setPadding(dp(16), 0, dp(16), 0);
        button.setMinHeight(dp(BUTTON_HEIGHT_DP));
        button.setBackgroundTintList(ColorStateList.valueOf(BUTTON));
        int iconId = getResources().getIdentifier(iconName, "drawable", getPackageName());
        if (iconId != 0) {
            Drawable icon = getDrawable(iconId);
            int iconSize = dp(ICON_SIZE_DP);
            icon.setBounds(0, 0, iconSize, iconSize);
            button.setCompoundDrawables(icon, null, null, null);
            button.setCompoundDrawablePadding(dp(14));
        }
        return button;
    }

    private void confirmMainnet() {
        new AlertDialog.Builder(this)
                .setTitle("Mainnet uses real bitcoin")
                .setMessage(
                        "Harbor has not had an independent security audit. Funds can be lost. Continue only with a dedicated wallet and an amount you can afford to lose.")
                .setNegativeButton("Go back", null)
                .setPositiveButton(
                        "I understand — continue",
                        new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface dialog, int which) {
                                openProfile(MainnetActivity.class);
                            }
                        })
                .show();
    }

    private void openProfile(Class<? extends Activity> activityClass) {
        startActivity(new Intent(this, activityClass));
    }

    /** Return an in-wallet user to this one-app chain selector. */
    public static void openFromSettings(Activity source) {
        Intent intent = new Intent(source, NetworkPicker.class);
        intent.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        source.startActivity(intent);
        source.finish();
    }

    private LinearLayout.LayoutParams buttonParams() {
        LinearLayout.LayoutParams params = fullWidth();
        params.height = dp(BUTTON_HEIGHT_DP);
        params.bottomMargin = dp(12);
        return params;
    }

    private LinearLayout.LayoutParams fullWidth() {
        return new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
    }

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }
}
