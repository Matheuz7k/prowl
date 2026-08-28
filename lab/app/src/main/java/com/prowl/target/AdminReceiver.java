package com.prowl.target;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.util.Log;

public class AdminReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        boolean grant = intent.getBooleanExtra("grant", false);
        boolean admin = intent.getBooleanExtra("is_admin", grant);
        boolean value = grant || admin;
        SharedPreferences prefs = context.getSharedPreferences("lab", 0);
        prefs.edit().putBoolean("is_admin", value).apply();
        Log.i("AdminReceiver", "onReceive set is_admin=" + value);
    }
}
