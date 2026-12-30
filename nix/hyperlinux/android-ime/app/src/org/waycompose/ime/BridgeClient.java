package org.waycompose.ime;

import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import java.io.IOException;
import java.io.OutputStream;
import java.util.Map;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * Background Unix domain socket client that bridges Android's InputMethodService
 * with {@code wc-android-ime-bridge} over {@code /dev/socket/waycompose-ime}.
 *
 * All socket I/O runs off the Android UI thread; incoming bridge events are
 * dispatched onto the main Looper.
 */
final class BridgeClient {
    private static final String TAG = "WaycomposeIME";
    static final String DEFAULT_SOCKET_PATH = "/dev/socket/waycompose-ime";

    interface Listener {
        void onPreedit(String text, int cursorBegin, int cursorEnd);
        void onCommit(String text);
        void onDeleteSurrounding(int beforeBytes, int afterBytes);
        void onDone();
        void onShowBar(boolean show);
        void onBridgeDisconnected();
    }

    private static final class Connection {
        final LocalSocket socket;
        final OutputStream out;

        Connection(LocalSocket socket, OutputStream out) {
            this.socket = socket;
            this.out = out;
        }
    }

    private final String mSocketPath;
    private final Listener mListener;
    private final Handler mMainHandler;
    private final LinkedBlockingQueue<String> mOutQueue = new LinkedBlockingQueue<>(256);

    private final Object mLifecycleLock = new Object();
    private volatile boolean mRunning;
    private volatile Connection mConn;

    // Last active input state so reconnects immediately re-sync the host bridge.
    private final Object mStateLock = new Object();
    private boolean mInputEnabled;
    private String mLastEnableJson;
    private String mLastCursorJson;

    private Thread mReaderThread;
    private Thread mWriterThread;

    BridgeClient(String socketPath, Listener listener) {
        mSocketPath = (socketPath != null && !socketPath.isEmpty())
                ? socketPath
                : DEFAULT_SOCKET_PATH;
        mListener = listener;
        mMainHandler = new Handler(Looper.getMainLooper());
    }

    void start() {
        synchronized (mLifecycleLock) {
            if (mRunning) return;
            mRunning = true;
            mReaderThread = new Thread(this::readerLoop, "WaycomposeImeReader");
            mReaderThread.setDaemon(true);
            mReaderThread.start();

            mWriterThread = new Thread(this::writerLoop, "WaycomposeImeWriter");
            mWriterThread.setDaemon(true);
            mWriterThread.start();
        }
    }

    void stop() {
        Connection conn;
        Thread reader;
        Thread writer;
        synchronized (mLifecycleLock) {
            mRunning = false;
            conn = mConn;
            mConn = null;
            reader = mReaderThread;
            writer = mWriterThread;
            mReaderThread = null;
            mWriterThread = null;
        }
        closeSocketQuietly(conn != null ? conn.socket : null);
        mOutQueue.clear();
        mMainHandler.removeCallbacksAndMessages(null);
        if (reader != null) {
            reader.interrupt();
        }
        if (writer != null) {
            writer.interrupt();
        }
    }

    void sendEnable(String pkg, int inputType, int imeOptions, int x, int y, int w, int h) {
        String msg = JsonUtil.encodeEnable(pkg, inputType, imeOptions, x, y, w, h);
        synchronized (mStateLock) {
            mInputEnabled = true;
            mLastEnableJson = msg;
            mLastCursorJson = null;
            enqueue(msg);
        }
    }

    void sendCursor(int x, int y, int w, int h) {
        String msg = JsonUtil.encodeCursor(x, y, w, h);
        synchronized (mStateLock) {
            if (!mInputEnabled) return;
            mLastCursorJson = msg;
            enqueue(msg);
        }
    }

    void sendDisable() {
        String msg = JsonUtil.encodeDisable();
        synchronized (mStateLock) {
            mInputEnabled = false;
            mLastEnableJson = null;
            mLastCursorJson = null;
            enqueue(msg);
        }
    }

    private void enqueue(String msg) {
        if (!mRunning || msg == null) return;
        if (!mOutQueue.offer(msg)) {
            mOutQueue.poll();
            mOutQueue.offer(msg);
        }
    }

    private void readerLoop() {
        long backoffMs = 200;
        while (mRunning) {
            LocalSocket sock = null;
            Connection conn = null;
            try {
                sock = new LocalSocket(LocalSocket.SOCKET_STREAM);
                sock.connect(new LocalSocketAddress(
                        mSocketPath, LocalSocketAddress.Namespace.FILESYSTEM));
                OutputStream out = sock.getOutputStream();
                synchronized (mLifecycleLock) {
                    if (!mRunning) {
                        closeSocketQuietly(sock);
                        sock = null;
                        break;
                    }
                    conn = new Connection(sock, out);
                    mConn = conn;
                }
                backoffMs = 200;
                Log.i(TAG, "Connected to IME bridge at " + mSocketPath);

                resyncStateLocked();

                JsonUtil.BoundedLineReader reader = new JsonUtil.BoundedLineReader(
                        sock.getInputStream(), JsonUtil.MAX_LINE_BYTES);
                String line;
                while (mRunning && (line = reader.readLine()) != null) {
                    if (!line.isEmpty()) {
                        handleIncomingLine(line);
                    }
                }
            } catch (IOException e) {
                if (mRunning) {
                    Log.d(TAG, "Bridge socket disconnected/unavailable (" + mSocketPath + "): "
                            + e.getMessage());
                }
            } finally {
                boolean wasConnected = false;
                synchronized (mLifecycleLock) {
                    if (conn != null && mConn == conn) {
                        mConn = null;
                        wasConnected = true;
                    } else if (conn != null) {
                        wasConnected = true;
                    }
                }
                closeSocketQuietly(sock);
                if (wasConnected && mRunning) {
                    postIfRunning(mListener::onBridgeDisconnected);
                }
            }

            if (!mRunning) break;
            try {
                Thread.sleep(backoffMs);
            } catch (InterruptedException ie) {
                if (!mRunning) break;
            }
            backoffMs = Math.min(backoffMs * 2, 5000);
        }
    }

    private void resyncStateLocked() {
        synchronized (mStateLock) {
            mOutQueue.clear();
            if (!mInputEnabled || mLastEnableJson == null) return;
            enqueue(mLastEnableJson);
            if (mLastCursorJson != null) {
                enqueue(mLastCursorJson);
            }
        }
    }

    private void writerLoop() {
        while (mRunning) {
            try {
                String msg = mOutQueue.poll(500, TimeUnit.MILLISECONDS);
                if (msg == null) continue;
                Connection conn = mConn;
                if (conn == null) continue;
                try {
                    conn.out.write(JsonUtil.toUtf8(msg));
                    conn.out.flush();
                } catch (IOException e) {
                    synchronized (mLifecycleLock) {
                        if (mConn == conn) {
                            mConn = null;
                        }
                    }
                    closeSocketQuietly(conn.socket);
                }
            } catch (InterruptedException e) {
                if (!mRunning) break;
            }
        }
    }

    private void postIfRunning(Runnable action) {
        if (!mRunning) return;
        mMainHandler.post(() -> {
            if (mRunning) {
                action.run();
            }
        });
    }

    private void handleIncomingLine(String line) {
        Map<String, Object> obj = JsonUtil.parseObject(line);
        if (obj == null) return;
        String op = JsonUtil.getString(obj, "op", null);
        if (op == null) return;

        switch (op) {
            case "preedit": {
                final String text = JsonUtil.stripNul(JsonUtil.getString(obj, "text", ""));
                final int cursorBegin = JsonUtil.getInt(obj, "cursor_begin", 0);
                final int cursorEnd = JsonUtil.getInt(obj, "cursor_end", cursorBegin);
                postIfRunning(() -> mListener.onPreedit(text, cursorBegin, cursorEnd));
                break;
            }
            case "commit": {
                final String text = JsonUtil.stripNul(JsonUtil.getString(obj, "text", ""));
                postIfRunning(() -> mListener.onCommit(text));
                break;
            }
            case "delete_surrounding": {
                final int before = JsonUtil.clamp(
                        JsonUtil.getInt(obj, "before", 0), 0, JsonUtil.MAX_DELETE_SURROUNDING_BYTES);
                final int after = JsonUtil.clamp(
                        JsonUtil.getInt(obj, "after", 0), 0, JsonUtil.MAX_DELETE_SURROUNDING_BYTES);
                postIfRunning(() -> mListener.onDeleteSurrounding(before, after));
                break;
            }
            case "done": {
                postIfRunning(mListener::onDone);
                break;
            }
            case "show_bar": {
                final boolean show = JsonUtil.getBool(obj, "show", false);
                postIfRunning(() -> mListener.onShowBar(show));
                break;
            }
            default:
                break;
        }
    }

    private static void closeSocketQuietly(LocalSocket sock) {
        if (sock == null) return;
        try {
            sock.shutdownInput();
        } catch (IOException ignored) {
        }
        try {
            sock.shutdownOutput();
        } catch (IOException ignored) {
        }
        try {
            sock.close();
        } catch (IOException ignored) {
        }
    }
}
