package test.phantom.okhttpcapture;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import java.net.InetAddress;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Collections;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

/**
 * Sends GET requests with a default OkHttpClient to a loopback capture server.
 *
 * <p>Extras: {@code url}, naming {@code server.phantom.test}; {@code requests},
 * the number of sequential requests; {@code close}, to drop the pooled
 * connection between requests; and {@code trust_all}, to accept the capture
 * server's throwaway certificate. Nothing else about the client is changed
 * except name resolution, which maps the host to the emulator's route to the
 * host loopback.
 */
public final class CaptureActivity extends Activity {
  private static final String TAG = "okhttpcapture";
  private static final String HOST = "server.phantom.test";

  @Override
  protected void onCreate(Bundle state) {
    super.onCreate(state);
    String url = getIntent().getStringExtra("url");
    int requests = getIntent().getIntExtra("requests", 1);
    boolean close = getIntent().getBooleanExtra("close", false);
    boolean trustAll = getIntent().getBooleanExtra("trust_all", false);
    new Thread(() -> run(url, requests, close, trustAll)).start();
  }

  private void run(String url, int requests, boolean close, boolean trustAll) {
    try {
      OkHttpClient.Builder builder =
          new OkHttpClient.Builder()
              .dns(
                  host -> {
                    if (!HOST.equals(host)) {
                      throw new java.net.UnknownHostException(host);
                    }
                    return Collections.singletonList(
                        InetAddress.getByAddress(HOST, new byte[] {10, 0, 2, 2}));
                  });
      if (trustAll) {
        X509TrustManager trust = new CaptureTrust();
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, new TrustManager[] {trust}, new SecureRandom());
        builder
            .sslSocketFactory(context.getSocketFactory(), trust)
            .hostnameVerifier((host, session) -> HOST.equals(host));
      }
      OkHttpClient client = builder.build();
      for (int index = 0; index < requests; index++) {
        Request request = new Request.Builder().url(url).build();
        try (Response response = client.newCall(request).execute()) {
          response.body().bytes();
          Log.i(TAG, "request " + index + " " + response.protocol() + " " + response.code());
        }
        if (close) {
          client.connectionPool().evictAll();
          Thread.sleep(500);
        }
      }
    } catch (Exception error) {
      Log.i(TAG, "failed: " + error);
    }
    Log.i(TAG, "done");
  }

  private static final class CaptureTrust implements X509TrustManager {
    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType) {
      throw new UnsupportedOperationException();
    }

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType) {}

    @Override
    public X509Certificate[] getAcceptedIssuers() {
      return new X509Certificate[0];
    }
  }
}
