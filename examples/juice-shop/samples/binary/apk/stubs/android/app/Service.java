package android.app;

public abstract class Service extends android.content.Context {
    public int onStartCommand(android.content.Intent intent, int flags, int startId) { return 0; }
    public abstract android.os.IBinder onBind(android.content.Intent intent);
}
