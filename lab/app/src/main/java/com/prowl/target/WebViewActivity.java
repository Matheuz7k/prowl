package com.prowl.target;

import android.app.Activity;
import android.net.Uri;
import android.os.Bundle;
import android.util.Log;
import android.webkit.WebView;

public class WebViewActivity extends Activity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        WebView web = new WebView(this);
        setContentView(web);
        web.getSettings().setJavaScriptEnabled(true);

        Uri data = getIntent().getData();
        String url = null;
        if (data != null) {
            url = data.getQueryParameter("url");
            if (url == null) {
                url = data.getQueryParameter("next");
            }
            if (url == null) {
                url = data.getQueryParameter("redirect");
            }
            if (url == null) {
                url = data.toString();
            }
        }

        Log.i("WebViewActivity", "loading " + url);
        if (url != null) {
            web.loadUrl(url);
        }
    }
}
