"""
Visualization module.
Generates Plotly charts and a NetworkX graph, exported as base64 PNG for embedding in HTML.
"""

import base64
import io
import json
from collections import Counter

from reconbot.core.models import ScanResult, RiskLevel
from reconbot.utils.logger import get_logger

log = get_logger(__name__)

RISK_COLORS = {
    RiskLevel.CRITICAL: "#ef4444",
    RiskLevel.HIGH: "#f97316",
    RiskLevel.MEDIUM: "#eab308",
    RiskLevel.LOW: "#3b82f6",
    RiskLevel.INFO: "#6b7280",
}


def _fig_to_b64(fig) -> str:
    """Convert a Plotly figure to base64 PNG string."""
    try:
        img_bytes = fig.to_image(format="png", width=700, height=400, scale=1.5)
        return base64.b64encode(img_bytes).decode()
    except Exception as e:
        log.debug("Chart export failed: %s", e)
        return ""


def risk_pie_chart(result: ScanResult) -> str:
    """Pie chart of findings by risk level."""
    try:
        import plotly.graph_objects as go

        counts = Counter(f.risk for f in result.all_findings)
        labels = [r.value.upper() for r in RiskLevel if counts.get(r, 0) > 0]
        values = [counts[r] for r in RiskLevel if counts.get(r, 0) > 0]
        colors = [RISK_COLORS[r] for r in RiskLevel if counts.get(r, 0) > 0]

        fig = go.Figure(data=[go.Pie(
            labels=labels,
            values=values,
            marker=dict(colors=colors),
            hole=0.4,
            textinfo="label+value",
        )])
        fig.update_layout(
            title="Findings by Risk Level",
            paper_bgcolor="#0d1117",
            plot_bgcolor="#0d1117",
            font=dict(color="#c9d1d9"),
            margin=dict(t=50, b=20, l=20, r=20),
            showlegend=True,
        )
        return _fig_to_b64(fig)
    except Exception as e:
        log.debug("Risk pie chart failed: %s", e)
        return ""


def subdomain_bar_chart(result: ScanResult) -> str:
    """Bar chart of top subdomains by number of open ports."""
    try:
        import plotly.graph_objects as go

        if not result.subdomains or not result.subdomains.subdomains:
            return ""

        subs = sorted(
            [s for s in result.subdomains.subdomains if s.open_ports],
            key=lambda s: len(s.open_ports),
            reverse=True,
        )[:15]

        if not subs:
            return ""

        fig = go.Figure(data=[go.Bar(
            x=[s.name for s in subs],
            y=[len(s.open_ports) for s in subs],
            marker_color="#58a6ff",
        )])
        fig.update_layout(
            title="Subdomains by Open Port Count",
            xaxis_title="Subdomain",
            yaxis_title="Open Ports",
            paper_bgcolor="#0d1117",
            plot_bgcolor="#161b22",
            font=dict(color="#c9d1d9"),
            margin=dict(t=50, b=100, l=40, r=20),
            xaxis=dict(tickangle=-45),
        )
        return _fig_to_b64(fig)
    except Exception as e:
        log.debug("Subdomain bar chart failed: %s", e)
        return ""


def network_graph(result: ScanResult) -> str:
    """
    NetworkX + Plotly network graph showing:
    domain → subdomains → IPs
    """
    try:
        import networkx as nx
        import plotly.graph_objects as go

        G = nx.DiGraph()
        G.add_node(result.domain, node_type="domain")

        if result.subdomains:
            for sub in result.subdomains.subdomains[:30]:  # cap for readability
                G.add_node(sub.name, node_type="subdomain")
                G.add_edge(result.domain, sub.name)
                for ip in sub.ips[:2]:
                    G.add_node(ip, node_type="ip")
                    G.add_edge(sub.name, ip)

        pos = nx.spring_layout(G, seed=42, k=2)

        edge_x, edge_y = [], []
        for u, v in G.edges():
            x0, y0 = pos[u]
            x1, y1 = pos[v]
            edge_x += [x0, x1, None]
            edge_y += [y0, y1, None]

        node_colors = {
            "domain": "#f97316",
            "subdomain": "#58a6ff",
            "ip": "#34d399",
        }

        node_x, node_y, node_text, node_color = [], [], [], []
        for node in G.nodes():
            x, y = pos[node]
            node_x.append(x)
            node_y.append(y)
            node_text.append(node)
            ntype = G.nodes[node].get("node_type", "subdomain")
            node_color.append(node_colors.get(ntype, "#6b7280"))

        fig = go.Figure()
        fig.add_trace(go.Scatter(
            x=edge_x, y=edge_y,
            mode="lines",
            line=dict(width=0.8, color="#30363d"),
            hoverinfo="none",
        ))
        fig.add_trace(go.Scatter(
            x=node_x, y=node_y,
            mode="markers+text",
            marker=dict(size=10, color=node_color),
            text=node_text,
            textposition="top center",
            textfont=dict(size=8, color="#c9d1d9"),
            hoverinfo="text",
        ))
        fig.update_layout(
            title="Domain Infrastructure Graph",
            showlegend=False,
            paper_bgcolor="#0d1117",
            plot_bgcolor="#0d1117",
            font=dict(color="#c9d1d9"),
            margin=dict(t=50, b=20, l=20, r=20),
            xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        )
        return _fig_to_b64(fig)
    except Exception as e:
        log.debug("Network graph failed: %s", e)
        return ""


def generate_all(result: ScanResult) -> dict[str, str]:
    """Generate all charts and return as {name: base64_png}."""
    log.info("[report] Generating visualizations...")
    return {
        "risk_pie": risk_pie_chart(result),
        "subdomain_bar": subdomain_bar_chart(result),
        "network_graph": network_graph(result),
    }
