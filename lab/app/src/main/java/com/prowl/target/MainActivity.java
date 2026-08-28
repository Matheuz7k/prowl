package com.prowl.target;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;

public class MainActivity extends Activity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Lab.seed(this);
        TextView view = new TextView(this);
        view.setText("prowl lab target: intentionally vulnerable IPC surface");
        setContentView(view);
        Log.i("MainActivity", "lab ready for " + getPackageName());
    }
}
