package io.trustaudit.service;

import io.trustaudit.model.AuditResult;
import org.springframework.stereotype.Service;

/**
 * Generates dynamic, embeddable SVG trust badges for READMEs, footers, and compliance portals.
 */
@Service
public class SvgBadgeService {

    /**
     * Renders a shields-style SVG badge reflecting the latest score and grade for a domain.
     */
    public String renderBadge(String domain, AuditResult audit) {
        String label = "TrustAudit";
        String value;
        String accentColor;

        if (audit == null) {
            value = escapeXml(domain) + " | Not Scanned";
            accentColor = "#64748b";
        } else {
            value = escapeXml(audit.getGrade()) + " (" + audit.getScore() + "/100)";
            if (audit.getScore() >= 88) {
                accentColor = "#10b981";
            } else if (audit.getScore() >= 70) {
                accentColor = "#06b6d4";
            } else if (audit.getScore() >= 50) {
                accentColor = "#f59e0b";
            } else {
                accentColor = "#f43f5e";
            }
        }

        int labelWidth = 84;
        int valueWidth = Math.max(96, value.length() * 7 + 18);
        int totalWidth = labelWidth + valueWidth;
        int labelCenter = labelWidth / 2;
        int valueCenter = labelWidth + (valueWidth / 2);

        return "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"" + totalWidth + "\" height=\"24\" role=\"img\" aria-label=\""
                + label + ": " + value + "\">\n"
                + "  <title>" + label + ": " + value + "</title>\n"
                + "  <linearGradient id=\"s\" x2=\"0\" y2=\"100%\">\n"
                + "    <stop offset=\"0\" stop-color=\"#fff\" stop-opacity=\".15\"/>\n"
                + "    <stop offset=\"1\" stop-opacity=\".15\"/>\n"
                + "  </linearGradient>\n"
                + "  <clipPath id=\"r\">\n"
                + "    <rect width=\"" + totalWidth + "\" height=\"24\" rx=\"4\" fill=\"#fff\"/>\n"
                + "  </clipPath>\n"
                + "  <g clip-path=\"url(#r)\">\n"
                + "    <rect width=\"" + labelWidth + "\" height=\"24\" fill=\"#0f172a\"/>\n"
                + "    <rect x=\"" + labelWidth + "\" width=\"" + valueWidth + "\" height=\"24\" fill=\"" + accentColor + "\"/>\n"
                + "    <rect width=\"" + totalWidth + "\" height=\"24\" fill=\"url(#s)\"/>\n"
                + "  </g>\n"
                + "  <g fill=\"#fff\" text-anchor=\"middle\" font-family=\"Verdana,Geneva,DejaVu Sans,sans-serif\" font-size=\"11\" font-weight=\"600\">\n"
                + "    <text x=\"" + labelCenter + "\" y=\"16\">" + label + "</text>\n"
                + "    <text x=\"" + valueCenter + "\" y=\"16\">" + value + "</text>\n"
                + "  </g>\n"
                + "</svg>";
    }

    private String escapeXml(String input) {
        if (input == null) {
            return "";
        }
        return input.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&apos;");
    }
}
