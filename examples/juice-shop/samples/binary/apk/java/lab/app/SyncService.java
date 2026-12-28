package lab.app;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;
import android.util.Log;

// Exported without a permission: any app can start it and choose the server.
public class SyncService extends Service {
    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String server = intent.getStringExtra("server");
        Log.d("PentaLab", "sync to " + (server == null ? MainActivity.ENDPOINT : server));
        return 0;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
