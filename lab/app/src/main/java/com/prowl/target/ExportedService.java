package com.prowl.target;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;
import android.util.Log;

public class ExportedService extends Service {

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String cmd = intent.getStringExtra("cmd");
        String count = intent.getStringExtra("count");
        Log.i("ExportedService", "onStartCommand cmd=" + cmd + " count=" + count);
        if (count != null) {
            int parsed = Integer.parseInt(count);
            Log.i("ExportedService", "count parsed to " + parsed);
        }
        if (cmd != null && cmd.startsWith("crash")) {
            throw new IllegalStateException("ExportedService boom for " + cmd);
        }
        return START_NOT_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
