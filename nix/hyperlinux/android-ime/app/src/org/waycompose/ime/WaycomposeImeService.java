package org.waycompose.ime;

import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.Matrix;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.inputmethodservice.InputMethodService;
import android.text.InputType;
import android.text.SpannableString;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.TextUtils;
import android.text.style.BackgroundColorSpan;
import android.text.style.ForegroundColorSpan;
import android.text.style.UnderlineSpan;
import android.util.DisplayMetrics;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.CursorAnchorInfo;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.nio.charset.StandardCharsets;

/**
 * Standard Android InputMethodService that bridges text input to the host
 * Wayland compositor's native IME (Waycompose on macOS/Windows, or KWin,
 * GNOME, COSMIC on Linux) via {@code /dev/socket/waycompose-ime}.
 *
 * Renders preedit text directly inside the focused Android field via
 * {@link InputConnection#setComposingText}, and displays a compact (~40dp)
 * adaptive floating preedit strip ONLY while actively composing non-empty
 * preedit text (or when {@code mShowBar} is explicitly enabled).
 */
public final class WaycomposeImeService extends InputMethodService implements BridgeClient.Listener {
    private static final String TAG = "WaycomposeIME";
    private static final int BAR_HEIGHT_DP = 40;

    private BridgeClient mBridge;

    // Input session state.
    private boolean mInputActive;
    private int mLastCursorX;
    private int mLastCursorY;
    private int mLastCursorW = 1;
    private int mLastCursorH = 24;
    private boolean mHasValidCursor;

    // Active composition state.
    private String mActivePreedit = "";
    private int mActiveCursorBegin;
    private int mActiveCursorEnd;
    private boolean mShowBar;

    // Double-buffered incoming bridge state applied atomically on "done".
    private boolean mHasPendingPreedit;
    private String mPendingPreedit = "";
    private int mPendingCursorBegin;
    private int mPendingCursorEnd;
    private boolean mHasPendingCommit;
    private String mPendingCommit = "";
    private int mPendingDeleteBefore;
    private int mPendingDeleteAfter;

    // Compact floating preedit bar views.
    private LinearLayout mBarContainer;
    private TextView mBadgeView;
    private TextView mPreeditView;

    @Override
    public void onCreate() {
        super.onCreate();
        String socketPath = resolveSocketPath();
        mBridge = new BridgeClient(socketPath, this);
        mBridge.start();
    }

    @Override
    public void onDestroy() {
        deactivateInput();
        if (mBridge != null) {
            mBridge.stop();
            mBridge = null;
        }
        mBarContainer = null;
        mBadgeView = null;
        mPreeditView = null;
        super.onDestroy();
    }

    @Override
    public boolean onEvaluateFullscreenMode() {
        return false;
    }

    @Override
    public boolean onEvaluateInputViewShown() {
        return shouldShowPreeditBar();
    }

    @Override
    public boolean onShowInputRequested(int flags, boolean configChange) {
        return shouldShowPreeditBar();
    }

    @Override
    public View onCreateInputView() {
        DisplayMetrics dm = getResources().getDisplayMetrics();
        int barHeightPx = dp(dm, BAR_HEIGHT_DP);
        int padH = dp(dm, 12);
        int padV = dp(dm, 6);
        int badgeGap = dp(dm, 8);
        int badgePadH = dp(dm, 6);
        int badgePadV = dp(dm, 2);

        mBarContainer = new LinearLayout(this);
        mBarContainer.setOrientation(LinearLayout.HORIZONTAL);
        mBarContainer.setGravity(Gravity.CENTER_VERTICAL);
        mBarContainer.setPadding(padH, padV, padH, padV);
        mBarContainer.setLayoutParams(new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, barHeightPx));
        mBarContainer.setMinimumHeight(barHeightPx);

        mBadgeView = new TextView(this);
        mBadgeView.setText("IME");
        mBadgeView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        mBadgeView.setTypeface(Typeface.DEFAULT_BOLD);
        mBadgeView.setPadding(badgePadH, badgePadV, badgePadH, badgePadV);
        LinearLayout.LayoutParams badgeLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        badgeLp.rightMargin = badgeGap;
        mBarContainer.addView(mBadgeView, badgeLp);

        mPreeditView = new TextView(this);
        mPreeditView.setSingleLine(true);
        mPreeditView.setEllipsize(TextUtils.TruncateAt.START);
        mPreeditView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f);
        mPreeditView.setTypeface(Typeface.SANS_SERIF);
        LinearLayout.LayoutParams textLp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        mBarContainer.addView(mPreeditView, textLp);

        applyBarTheme();
        refreshPreeditBar();
        return mBarContainer;
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        applyBarTheme();
        refreshPreeditBar();
    }

    @Override
    public void onComputeInsets(Insets outInsets) {
        super.onComputeInsets(outInsets);
        if (!shouldShowPreeditBar()) {
            outInsets.contentTopInsets = outInsets.visibleTopInsets;
            outInsets.touchableInsets = Insets.TOUCHABLE_INSETS_VISIBLE;
        }
    }

    @Override
    public void onStartInput(EditorInfo attribute, boolean restarting) {
        super.onStartInput(attribute, restarting);
        resetPendingEvents();

        if (attribute == null || attribute.inputType == InputType.TYPE_NULL) {
            deactivateInput();
            return;
        }

        if (!restarting) {
            clearActivePreedit(false);
            mHasValidCursor = false;
            mLastCursorX = 0;
            mLastCursorY = 0;
            mLastCursorW = 1;
            mLastCursorH = 24;
        }

        mInputActive = true;
        InputConnection ic = getCurrentInputConnection();
        if (ic != null) {
            ic.requestCursorUpdates(
                    InputConnection.CURSOR_UPDATE_IMMEDIATE | InputConnection.CURSOR_UPDATE_MONITOR);
        }

        if (mBridge != null) {
            String pkg = attribute.packageName != null ? attribute.packageName : "";
            mBridge.sendEnable(
                    pkg,
                    attribute.inputType,
                    attribute.imeOptions,
                    mLastCursorX,
                    mLastCursorY,
                    mLastCursorW,
                    mLastCursorH);
        }
        syncInputViewVisibility();
    }

    @Override
    public void onUpdateCursorAnchorInfo(CursorAnchorInfo info) {
        super.onUpdateCursorAnchorInfo(info);
        if (!mInputActive || info == null) {
            return;
        }

        float localLeft;
        float localTop;
        float localRight;
        float localBottom;

        float markerX = info.getInsertionMarkerHorizontal();
        float markerTop = info.getInsertionMarkerTop();
        float markerBottom = info.getInsertionMarkerBottom();
        if (Float.isFinite(markerX) && Float.isFinite(markerTop) && Float.isFinite(markerBottom)) {
            localLeft = markerX;
            localTop = Math.min(markerTop, markerBottom);
            localRight = markerX + 1f;
            localBottom = Math.max(markerTop, markerBottom);
        } else {
            RectF charBounds = info.getCharacterBounds(0);
            if (charBounds == null || charBounds.isEmpty()
                    || !Float.isFinite(charBounds.left)
                    || !Float.isFinite(charBounds.top)
                    || !Float.isFinite(charBounds.right)
                    || !Float.isFinite(charBounds.bottom)) {
                return;
            }
            localLeft = charBounds.left;
            localTop = charBounds.top;
            localRight = charBounds.right;
            localBottom = charBounds.bottom;
        }

        RectF screenRect = new RectF(localLeft, localTop, localRight, localBottom);
        Matrix matrix = info.getMatrix();
        if (matrix != null) {
            matrix.mapRect(screenRect);
        }
        if (!Float.isFinite(screenRect.left)
                || !Float.isFinite(screenRect.top)
                || !Float.isFinite(screenRect.right)
                || !Float.isFinite(screenRect.bottom)) {
            return;
        }

        int x = Math.round(screenRect.left);
        int y = Math.round(screenRect.top);
        int w = Math.max(1, Math.round(screenRect.width()));
        int h = Math.max(1, Math.round(screenRect.height()));

        if (mHasValidCursor
                && x == mLastCursorX
                && y == mLastCursorY
                && w == mLastCursorW
                && h == mLastCursorH) {
            return;
        }

        mHasValidCursor = true;
        mLastCursorX = x;
        mLastCursorY = y;
        mLastCursorW = w;
        mLastCursorH = h;

        if (mBridge != null) {
            mBridge.sendCursor(x, y, w, h);
        }
    }

    @Override
    public void onFinishInput() {
        deactivateInput();
        super.onFinishInput();
    }

    // ---- BridgeClient.Listener (called on main thread) ----

    @Override
    public void onPreedit(String text, int cursorBegin, int cursorEnd) {
        mHasPendingPreedit = true;
        mPendingPreedit = text != null ? text : "";
        mPendingCursorBegin = cursorBegin;
        mPendingCursorEnd = cursorEnd;
    }

    @Override
    public void onCommit(String text) {
        mHasPendingCommit = true;
        mPendingCommit = text != null ? text : "";
    }

    @Override
    public void onDeleteSurrounding(int beforeBytes, int afterBytes) {
        mPendingDeleteBefore = JsonUtil.clamp(beforeBytes, 0, JsonUtil.MAX_DELETE_SURROUNDING_BYTES);
        mPendingDeleteAfter = JsonUtil.clamp(afterBytes, 0, JsonUtil.MAX_DELETE_SURROUNDING_BYTES);
    }

    @Override
    public void onShowBar(boolean show) {
        mShowBar = show;
        syncInputViewVisibility();
    }

    @Override
    public void onBridgeDisconnected() {
        resetPendingEvents();
        clearActivePreedit(true);
    }

    @Override
    public void onDone() {
        InputConnection ic = getCurrentInputConnection();

        final boolean hasPreedit = mHasPendingPreedit;
        final String preedit = mPendingPreedit;
        final int cursorBegin = mPendingCursorBegin;
        final int cursorEnd = mPendingCursorEnd;
        final boolean hasCommit = mHasPendingCommit;
        final String commit = mPendingCommit;
        final int deleteBefore = JsonUtil.clamp(
                mPendingDeleteBefore, 0, JsonUtil.MAX_DELETE_SURROUNDING_BYTES);
        final int deleteAfter = JsonUtil.clamp(
                mPendingDeleteAfter, 0, JsonUtil.MAX_DELETE_SURROUNDING_BYTES);
        resetPendingEvents();

        if (!mInputActive || ic == null) {
            mActivePreedit = "";
            mActiveCursorBegin = 0;
            mActiveCursorEnd = 0;
            syncInputViewVisibility();
            return;
        }

        boolean batchStarted = false;
        try {
            batchStarted = ic.beginBatchEdit();
            // Follow zwp_text_input_v3.done evaluation order:
            // 1. Clear active preedit before deleting surrounding text.
            boolean hadPreedit = !mActivePreedit.isEmpty();
            if (hadPreedit && (deleteBefore > 0 || deleteAfter > 0)) {
                ic.setComposingText("", 1);
                hadPreedit = false;
            }

            // 2. Delete requested surrounding text (UTF-8 bytes -> UTF-16 chars).
            if (deleteBefore > 0 || deleteAfter > 0) {
                CharSequence beforeText = deleteBefore > 0
                        ? ic.getTextBeforeCursor(deleteBefore, 0) : "";
                CharSequence afterText = deleteAfter > 0
                        ? ic.getTextAfterCursor(deleteAfter, 0) : "";
                int beforeChars = JsonUtil.utf8BytesBeforeToUtf16Chars(beforeText, deleteBefore);
                int afterChars = JsonUtil.utf8BytesAfterToUtf16Chars(afterText, deleteAfter);
                if (beforeChars > 0 || afterChars > 0) {
                    ic.deleteSurroundingText(beforeChars, afterChars);
                }
            }

            // 3. Insert commit string with cursor at its end.
            if (hasCommit && !commit.isEmpty()) {
                ic.commitText(commit, 1);
                hadPreedit = false;
            }

            // 4. Insert new preedit text or finish composition.
            if (hasPreedit && !preedit.isEmpty()) {
                SpannableString styled = new SpannableString(preedit);
                styled.setSpan(new UnderlineSpan(), 0, styled.length(),
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                int newCursorPos = (cursorBegin == 0 && cursorEnd == 0) ? 0 : 1;
                ic.setComposingText(styled, newCursorPos);
                mActivePreedit = preedit;
                mActiveCursorBegin = cursorBegin;
                mActiveCursorEnd = cursorEnd;
            } else {
                if (hadPreedit) {
                    ic.setComposingText("", 1);
                    ic.finishComposingText();
                } else if (hasPreedit) {
                    ic.finishComposingText();
                }
                mActivePreedit = "";
                mActiveCursorBegin = 0;
                mActiveCursorEnd = 0;
            }
        } catch (RuntimeException e) {
            Log.w(TAG, "InputConnection failed during onDone: " + e.getMessage());
            mActivePreedit = "";
            mActiveCursorBegin = 0;
            mActiveCursorEnd = 0;
        } finally {
            if (batchStarted) {
                try {
                    ic.endBatchEdit();
                } catch (RuntimeException ignored) {
                }
            }
        }

        syncInputViewVisibility();
    }

    // ---- Internal helpers ----

    private void deactivateInput() {
        boolean wasActive = mInputActive;
        mInputActive = false;
        resetPendingEvents();
        clearActivePreedit(true);
        if (wasActive && mBridge != null) {
            mBridge.sendDisable();
        }
    }

    private void clearActivePreedit(boolean finishOnIc) {
        if (finishOnIc && !mActivePreedit.isEmpty()) {
            InputConnection ic = getCurrentInputConnection();
            if (ic != null) {
                ic.finishComposingText();
            }
        }
        mActivePreedit = "";
        mActiveCursorBegin = 0;
        mActiveCursorEnd = 0;
        syncInputViewVisibility();
    }

    private void resetPendingEvents() {
        mHasPendingPreedit = false;
        mPendingPreedit = "";
        mPendingCursorBegin = 0;
        mPendingCursorEnd = 0;
        mHasPendingCommit = false;
        mPendingCommit = "";
        mPendingDeleteBefore = 0;
        mPendingDeleteAfter = 0;
    }

    private boolean shouldShowPreeditBar() {
        return mShowBar || !mActivePreedit.isEmpty();
    }

    private void syncInputViewVisibility() {
        boolean visible = shouldShowPreeditBar();
        refreshPreeditBar();
        updateInputViewShown();
        if (visible) {
            if (!isInputViewShown()) {
                showWindow(true);
            }
        } else {
            if (isInputViewShown()) {
                hideWindow();
            }
        }
    }

    private void refreshPreeditBar() {
        if (mBarContainer == null || mPreeditView == null) {
            return;
        }
        boolean visible = shouldShowPreeditBar();
        mBarContainer.setVisibility(visible ? View.VISIBLE : View.GONE);
        if (!visible) {
            mPreeditView.setText("");
            return;
        }
        if (mActivePreedit.isEmpty()) {
            mPreeditView.setText("");
            return;
        }

        boolean dark = isDarkTheme();
        int accentColor = dark ? Color.parseColor("#6EA8FE") : Color.parseColor("#0D6EFD");
        int selBgColor = dark ? Color.parseColor("#446EA8FE") : Color.parseColor("#330D6EFD");

        SpannableStringBuilder sb = new SpannableStringBuilder(mActivePreedit);
        sb.setSpan(new UnderlineSpan(), 0, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);

        if (mActiveCursorBegin >= 0 && mActiveCursorEnd >= 0) {
            int start = JsonUtil.utf8ByteOffsetToUtf16Index(mActivePreedit, mActiveCursorBegin);
            int end = JsonUtil.utf8ByteOffsetToUtf16Index(mActivePreedit, mActiveCursorEnd);
            if (end < start) {
                int tmp = start;
                start = end;
                end = tmp;
            }
            if (end > start) {
                sb.setSpan(new BackgroundColorSpan(selBgColor), start, end,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            } else {
                // Insert a slim caret indicator at the UTF-16 cursor offset.
                sb.insert(start, "\u258F");
                sb.setSpan(new ForegroundColorSpan(accentColor), start, start + 1,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            }
        }
        mPreeditView.setText(sb);
    }

    private void applyBarTheme() {
        if (mBarContainer == null || mBadgeView == null || mPreeditView == null) {
            return;
        }
        boolean dark = isDarkTheme();
        DisplayMetrics dm = getResources().getDisplayMetrics();

        GradientDrawable barBg = new GradientDrawable();
        barBg.setColor(dark ? Color.parseColor("#EE1E2026") : Color.parseColor("#F5F6F7FA"));
        barBg.setStroke(dp(dm, 1), dark ? Color.parseColor("#33FFFFFF") : Color.parseColor("#22000000"));
        mBarContainer.setBackground(barBg);

        GradientDrawable badgeBg = new GradientDrawable();
        badgeBg.setCornerRadius(dp(dm, 4));
        badgeBg.setColor(dark ? Color.parseColor("#2C313C") : Color.parseColor("#E3E7EE"));
        mBadgeView.setBackground(badgeBg);
        mBadgeView.setTextColor(dark ? Color.parseColor("#A6B0C0") : Color.parseColor("#4D5664"));

        mPreeditView.setTextColor(dark ? Color.parseColor("#F4F6FA") : Color.parseColor("#181B20"));
    }

    private boolean isDarkTheme() {
        int night = getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK;
        return night == Configuration.UI_MODE_NIGHT_YES;
    }

    private static int dp(DisplayMetrics dm, int dips) {
        return Math.max(1, Math.round(
                TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, dips, dm)));
    }

    private static String resolveSocketPath() {
        try {
            Class<?> sp = Class.forName("android.os.SystemProperties");
            String val = (String) sp.getMethod("get", String.class, String.class)
                    .invoke(null, "waycompose.ime.socket", "");
            if (val != null
                    && val.startsWith("/")
                    && val.indexOf('\0') < 0
                    && !val.contains("..")
                    && val.getBytes(StandardCharsets.UTF_8).length < 108) {
                return val;
            }
        } catch (Throwable ignored) {
        }
        return BridgeClient.DEFAULT_SOCKET_PATH;
    }
}
