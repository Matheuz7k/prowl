package com.prowl.target;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

import java.io.File;

public class WipeReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        File dir = new File(context.getFilesDir(), Lab.PUBLIC_DIR);
        File[] files = dir.listFiles();
        int removed = 0;
        if (files != null) {
            for (File file : files) {
                if (file.delete()) {
                    removed++;
                }
            }
        }
        Log.w("WipeReceiver", "onReceive removed " + removed + " file(s) from " + dir);
    }
}
