package io.trustaudit.service;

import io.trustaudit.model.AuditResult;
import io.trustaudit.model.AuditResult.HeaderCheck;
import io.trustaudit.model.AuditResult.TrackerFinding;
import org.springframework.stereotype.Service;

/**
 * Generates self-contained printable HTML compliance reports for executive sharing or PDF print.
 */
@Service
public class ReportExportService {

    /**
     * Renders an escaped standalone HTML audit report.
     */
    public String renderHtmlReport(AuditResult audit) {
        StringBuilder sb = new StringBuilder();
        sb.append("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">")
          .append("<title>TrustAudit Compliance Report - ").append(esc(audit.getDomain())).append("</title>")
          .append("<style>")
          .append("body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:920px;margin:40px auto;padding:0 24px;color:#0f172a;line-height:1.5;}")
          .append("header{display:flex;justify-content:space-between;align-items:center;border-bottom:2px solid #e2e8f0;padding-bottom:16px;margin-bottom:24px;}")
          .append(".badge{font-size:28px;font-weight:800;padding:10px 20px;border-radius:10px;background:#0f172a;color:#fff;}")
          .append(".grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:20px 0;}")
          .append(".card{border:1px solid #cbd5e1;border-radius:8px;padding:12px;background:#f8fafc;}")
          .append("table{width:100%;border-collapse:collapse;margin:16px 0;}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #e2e8f0;font-size:14px;}")
          .append("th{background:#f1f5f9;}pre{background:#0f172a;color:#e2e8f0;padding:14px;border-radius:8px;overflow:auto;font-size:12px;}")
          .append(".PASS{color:#059669;font-weight:700;}.WARN{color:#d97706;font-weight:700;}.FAIL{color:#e11d48;font-weight:700;}")
          .append("</style></head><body>");

        sb.append("<header><div><h1 style=\"margin:0\">TrustAudit Compliance Report</h1>")
          .append("<div style=\"color:#475569\">Target: ").append(esc(audit.getFinalUrl()))
          .append(" &middot; Audited: ").append(esc(audit.getCreatedAt())).append("</div></div>")
          .append("<div class=\"badge\">").append(esc(audit.getGrade())).append(" &middot; ")
          .append(audit.getScore()).append("/100</div></header>");

        sb.append("<div class=\"grid\">")
          .append(metricCard("TLS & Transport", audit.getBreakdown().getTlsScore() + " / 25"))
          .append(metricCard("Security Headers", audit.getBreakdown().getHeadersScore() + " / 35"))
          .append(metricCard("Privacy & Trackers", audit.getBreakdown().getPrivacyScore() + " / 25"))
          .append(metricCard("Supply Chain", audit.getBreakdown().getSupplyChainScore() + " / 15"))
          .append("</div>");

        sb.append("<h2>HTTP Security Headers</h2><table><thead><tr><th>Header</th><th>Status</th><th>Value / Recommendation</th></tr></thead><tbody>");
        for (HeaderCheck h : audit.getHeaders()) {
            sb.append("<tr><td><strong>").append(esc(h.getName())).append("</strong></td>")
              .append("<td class=\"").append(esc(h.getStatus())).append("\">").append(esc(h.getStatus())).append("</td>")
              .append("<td>").append(esc(h.getValue() != null ? h.getValue() : h.getRecommendation())).append("</td></tr>");
        }
        sb.append("</tbody></table>");

        sb.append("<h2>Third-Party Trackers & Scripts (").append(audit.getTrackers().size()).append(")</h2>");
        if (audit.getTrackers().isEmpty()) {
            sb.append("<p>No known third-party tracking scripts were detected.</p>");
        } else {
            sb.append("<table><thead><tr><th>Vendor</th><th>Category</th><th>Risk</th></tr></thead><tbody>");
            for (TrackerFinding t : audit.getTrackers()) {
                sb.append("<tr><td>").append(esc(t.getVendor())).append("</td><td>")
                  .append(esc(t.getCategory())).append("</td><td>").append(esc(t.getRiskLevel())).append("</td></tr>");
            }
            sb.append("</tbody></table>");
        }

        sb.append("<h2>Recommended Nginx Remediation</h2><pre>")
          .append(esc(audit.getRemediations().getNginx())).append("</pre>");
        sb.append("</body></html>");
        return sb.toString();
    }

    private String metricCard(String label, String value) {
        return "<div class=\"card\"><div style=\"font-size:12px;color:#64748b\">" + esc(label)
                + "</div><div style=\"font-size:20px;font-weight:700\">" + esc(value) + "</div></div>";
    }

    private String esc(String s) {
        if (s == null) {
            return "";
        }
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }
}
