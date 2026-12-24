package lab.app;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.webkit.WebSettings;
import android.webkit.WebView;

public class MainActivity extends Activity {
    static final String ENDPOINT = "http://10.0.2.2:3000/lab/";
    static final String API_KEY = "FAKE_API_KEY_DO_NOT_USE_0000";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        WebView web = new WebView(this);
        WebSettings settings = web.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setAllowFileAccess(true);
        // The page comes from the caller's intent and is not checked.
        String page = getIntent().getStringExtra("page");
        Log.d("PentaLab", "api key " + API_KEY);
        web.loadUrl(ENDPOINT + (page == null ? "" : page));
        setContentView(web);
    }
}
