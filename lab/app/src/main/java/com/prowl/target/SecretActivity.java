package com.prowl.target;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.util.Log;

public class SecretActivity extends Activity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Intent result = new Intent();
        result.putExtra("token", "PROWL{activity_result_leak}");
        result.putExtra("account", "victim@lab.prowl.test");
        setResult(RESULT_OK, result);
        Log.i("SecretActivity", "returning result to " + getCallingPackage()
                + " token=PROWL{activity_result_leak}");
        finish();
    }
}
