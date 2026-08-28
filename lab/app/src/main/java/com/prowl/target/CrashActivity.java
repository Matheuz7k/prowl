package com.prowl.target;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;

public class CrashActivity extends Activity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String raw = getIntent().getStringExtra("n");
        Log.i("CrashActivity", "parsing extra n=" + raw);
        int index = Integer.parseInt(raw);
        int[] table = new int[4];
        table[index] = index;
        TextView view = new TextView(this);
        view.setText("value " + table[index]);
        setContentView(view);
    }
}
