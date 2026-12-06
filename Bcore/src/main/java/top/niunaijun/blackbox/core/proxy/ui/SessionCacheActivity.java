package top.niunaijun.blackbox.core.proxy.ui;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import top.niunaijun.blackbox.R;
import top.niunaijun.blackbox.core.proxy.SessionCacheManager;

public class SessionCacheActivity extends Activity {

    private TextView mTvHeaderTitle;
    private TextView mTvEmptyHint;
    private LinearLayout mLayoutDetailActions;
    private ListView mListView;

    private String mCurrentSessionId = null;
    private List<SessionCacheManager.SessionSummary> mSessions = new ArrayList<>();
    private List<SessionCacheManager.RequestRecord> mRequests = new ArrayList<>();
    private final Set<String> mSelectedRequestIds = new HashSet<>();

    public static void start(Context context) {
        Intent intent = new Intent(context, SessionCacheActivity.class);
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        context.startActivity(intent);
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.bbx_activity_session_cache);

        mTvHeaderTitle = findViewById(R.id.tv_header_title);
        mTvEmptyHint = findViewById(R.id.tv_empty_hint);
        mLayoutDetailActions = findViewById(R.id.layout_detail_actions);
        mListView = findViewById(R.id.list_items);

        Button btnBack = findViewById(R.id.btn_back);
        CheckBox cbProxyToggle = findViewById(R.id.cb_proxy_toggle);
        Button btnSelectLarge = findViewById(R.id.btn_select_large);
        Button btnPurgeStaging = findViewById(R.id.btn_purge_staging);
        Button btnAdoptSelected = findViewById(R.id.btn_adopt_selected);

        cbProxyToggle.setChecked(SessionCacheManager.isProxyEnabled());
        cbProxyToggle.setOnCheckedChangeListener((v, isChecked) -> {
            SessionCacheManager.setProxyEnabled(isChecked);
            Toast.makeText(this, isChecked
                    ? "通信記録を有効化しました（次回起動したアプリから適用）"
                    : "通信記録を停止しました（次回起動したアプリから適用）", Toast.LENGTH_LONG).show();
        });

        btnBack.setOnClickListener(v -> handleBackNavigation());

        btnSelectLarge.setOnClickListener(v -> {
            mSelectedRequestIds.clear();
            for (SessionCacheManager.RequestRecord r : mRequests) {
                if (!r.adopted && r.stagingPath != null && r.contentLength >= 1024L * 1024L) {
                    mSelectedRequestIds.add(r.requestId);
                }
            }
            ((BaseAdapter) mListView.getAdapter()).notifyDataSetChanged();
            Toast.makeText(this, mSelectedRequestIds.size() + " 件の大容量ファイルを選択しました", Toast.LENGTH_SHORT).show();
        });

        btnAdoptSelected.setOnClickListener(v -> {
            if (mCurrentSessionId == null || mSelectedRequestIds.isEmpty()) {
                Toast.makeText(this, "採用するファイルにチェックを入れてください", Toast.LENGTH_SHORT).show();
                return;
            }
            int count = SessionCacheManager.adoptSelectedRequests(mCurrentSessionId, mSelectedRequestIds);
            mSelectedRequestIds.clear();
            Toast.makeText(this, count + " 件を共有キャッシュに採用しました（HTTPS はサーバーが ETag / Last-Modified を返すものだけ配信されます）", Toast.LENGTH_LONG).show();
            showSessionDetail(mCurrentSessionId);
        });

        btnPurgeStaging.setOnClickListener(v -> {
            if (mCurrentSessionId == null) return;
            long freed = SessionCacheManager.purgeUnadoptedStaging(mCurrentSessionId);
            Toast.makeText(this, "未採用の一時ファイルを削除 (" + formatBytes(freed) + " 解放)", Toast.LENGTH_SHORT).show();
            showSessionDetail(mCurrentSessionId);
        });

        mListView.setOnItemClickListener((parent, view, position, id) -> {
            if (mCurrentSessionId == null) {
                SessionCacheManager.SessionSummary sum = mSessions.get(position);
                showSessionDetail(sum.sessionId);
            } else {
                SessionCacheManager.RequestRecord rec = mRequests.get(position);
                if (rec.adopted || rec.stagingPath == null) {
                    Toast.makeText(this, "既に共有キャッシュに採用済みです", Toast.LENGTH_SHORT).show();
                    return;
                }
                if (mSelectedRequestIds.contains(rec.requestId)) {
                    mSelectedRequestIds.remove(rec.requestId);
                } else {
                    mSelectedRequestIds.add(rec.requestId);
                }
                ((BaseAdapter) mListView.getAdapter()).notifyDataSetChanged();
            }
        });

        showSessionList();
    }

    @Override
    public void onBackPressed() {
        handleBackNavigation();
    }

    private void handleBackNavigation() {
        if (mCurrentSessionId != null) {
            showSessionList();
        } else {
            finish();
        }
    }

    private void showSessionList() {
        mCurrentSessionId = null;
        mSelectedRequestIds.clear();
        mTvHeaderTitle.setText("起動セッション一覧");
        mLayoutDetailActions.setVisibility(View.GONE);

        mSessions = SessionCacheManager.listSessions();
        mTvEmptyHint.setVisibility(mSessions.isEmpty() ? View.VISIBLE : View.GONE);
        mListView.setAdapter(new SessionListAdapter());
    }

    private void showSessionDetail(String sessionId) {
        mCurrentSessionId = sessionId;
        mSelectedRequestIds.clear();
        mTvHeaderTitle.setText(sessionId);
        mLayoutDetailActions.setVisibility(View.VISIBLE);

        mRequests = SessionCacheManager.getSessionRequests(sessionId);
        mTvEmptyHint.setVisibility(mRequests.isEmpty() ? View.VISIBLE : View.GONE);
        mListView.setAdapter(new RequestListAdapter());
    }

    private class SessionListAdapter extends BaseAdapter {
        private final SimpleDateFormat sdf = new SimpleDateFormat("yyyy/MM/dd HH:mm:ss", Locale.US);

        @Override public int getCount() { return mSessions.size(); }
        @Override public Object getItem(int pos) { return mSessions.get(pos); }
        @Override public long getItemId(int pos) { return pos; }

        @Override
        public View getView(int pos, View convertView, ViewGroup parent) {
            if (convertView == null) {
                convertView = LayoutInflater.from(SessionCacheActivity.this)
                        .inflate(R.layout.bbx_item_session_row, parent, false);
            }
            SessionCacheManager.SessionSummary item = mSessions.get(pos);
            CheckBox cb = convertView.findViewById(R.id.cb_select);
            TextView title = convertView.findViewById(R.id.tv_item_title);
            TextView sub = convertView.findViewById(R.id.tv_item_subtitle);
            TextView badge = convertView.findViewById(R.id.tv_item_badge);

            cb.setVisibility(View.GONE);
            title.setText(item.packageName != null ? item.packageName : item.sessionId);
            sub.setText("起動: " + sdf.format(new Date(item.createdAt)) +
                    " | 通信: " + item.totalRequests + "件 | 新規DL: " + formatBytes(item.totalDownloadedBytes));
            badge.setText("採用済: " + item.adoptedCount);
            badge.setBackgroundColor(Color.parseColor("#DBEAFE"));
            badge.setTextColor(Color.parseColor("#1D4ED8"));
            return convertView;
        }
    }

    private class RequestListAdapter extends BaseAdapter {
        @Override public int getCount() { return mRequests.size(); }
        @Override public Object getItem(int pos) { return mRequests.get(pos); }
        @Override public long getItemId(int pos) { return pos; }

        @Override
        public View getView(int pos, View convertView, ViewGroup parent) {
            if (convertView == null) {
                convertView = LayoutInflater.from(SessionCacheActivity.this)
                        .inflate(R.layout.bbx_item_session_row, parent, false);
            }
            SessionCacheManager.RequestRecord rec = mRequests.get(pos);
            CheckBox cb = convertView.findViewById(R.id.cb_select);
            TextView title = convertView.findViewById(R.id.tv_item_title);
            TextView sub = convertView.findViewById(R.id.tv_item_subtitle);
            TextView badge = convertView.findViewById(R.id.tv_item_badge);

            cb.setVisibility(View.VISIBLE);
            boolean isAdopted = rec.adopted || rec.stagingPath == null;
            cb.setEnabled(!isAdopted);
            cb.setChecked(isAdopted || mSelectedRequestIds.contains(rec.requestId));

            title.setText(rec.normalizedKey);
            sub.setText("サイズ: " + formatBytes(rec.contentLength) + " | URL: " + rec.fullUrl);

            if (rec.cacheHit) {
                badge.setText("HIT (高速配信)");
                badge.setBackgroundColor(Color.parseColor("#DCFCE7"));
                badge.setTextColor(Color.parseColor("#15803D"));
            } else if (rec.adopted && rec.autoShared) {
                badge.setText("自動共有");
                badge.setBackgroundColor(Color.parseColor("#E0E7FF"));
                badge.setTextColor(Color.parseColor("#4338CA"));
            } else if (rec.adopted) {
                badge.setText("採用済み");
                badge.setBackgroundColor(Color.parseColor("#DBEAFE"));
                badge.setTextColor(Color.parseColor("#1D4ED8"));
            } else if (rec.stagingPath == null) {
                badge.setText("削除済み");
                badge.setBackgroundColor(Color.parseColor("#F1F5F9"));
                badge.setTextColor(Color.parseColor("#64748B"));
            } else {
                badge.setText("未採用 (一時)");
                badge.setBackgroundColor(Color.parseColor("#FEF3C7"));
                badge.setTextColor(Color.parseColor("#B45309"));
            }
            return convertView;
        }
    }

    private static String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " B";
        double kb = bytes / 1024.0;
        if (kb < 1024) return String.format(Locale.US, "%.1f KB", kb);
        double mb = kb / 1024.0;
        if (mb < 1024) return String.format(Locale.US, "%.2f MB", mb);
        double gb = mb / 1024.0;
        return String.format(Locale.US, "%.2f GB", gb);
    }
}
