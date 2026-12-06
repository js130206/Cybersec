import streamlit as st
import yaml
import copy
import re

st.set_page_config(page_title="SignalPath | Attack-Path Simulator", layout="wide")

# --- SAMPLE VULNERABLE DOCKER-COMPOSE FOR DEMO ---
DEMO_YAML = """version: '3.8'
services:
  frontend:
    image: nginx:latest
    ports:
      - "80:80"
    depends_on:
      - backend_api

  backend_api:
    image: node:18
    ports:
      - "3000:3000"
    privileged: true
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    environment:
      - DB_PASSWORD=super_secret_prod_pass
      - JWT_SECRET=my_hardcoded_jwt_key
    depends_on:
      - customer_db
      - redis_cache

  customer_db:
    image: postgres:15
    ports:
      - "5432:5432"
    environment:
      - POSTGRES_PASSWORD=admin123

  redis_cache:
    image: redis:7
    ports:
      - "6379:6379"
"""

SENSITIVE_DB_PORTS = {"5432", "3306", "27017", "6379", "1433"}
SECRET_PATTERN = re.compile(r"(PASSWORD|SECRET|KEY|TOKEN)", re.IGNORECASE)


def analyze_compose(data):
    services = data.get("services", {})
    findings = []
    nodes = {}
    edges = []

    for name, cfg in services.items():
        if not isinstance(cfg, dict):
            continue
        ports = [str(p) for p in cfg.get("ports", [])]
        env = cfg.get("environment", [])
        volumes = [str(v) for v in cfg.get("volumes", [])]
        privileged = cfg.get("privileged", False)
        depends = cfg.get("depends_on", [])
        if isinstance(depends, dict):
            depends = list(depends.keys())

        is_exposed = len(ports) > 0
        service_risks = []

        # 1. Check exposed DB/Cache ports
        for p in ports:
            host_port = p.split(":")[0]
            if host_port in SENSITIVE_DB_PORTS:
                risk = {
                    "id": f"db_port_{name}",
                    "service": name,
                    "severity": "CRITICAL",
                    "title": f"Direct Internet Exposure on Port {host_port}",
                    "explain": f"`{name}` exposes a sensitive database/cache port (`{p}`) directly to the host/internet. Attackers can brute-force or exploit it without even touching your app.",
                    "fix_label": f"Close public port {p} on `{name}` (keep internal only)",
                    "type": "db_port",
                    "value": p,
                }
                findings.append(risk)
                service_risks.append(risk)

        # 2. Check Docker socket mount
        for v in volumes:
            if "docker.sock" in v:
                risk = {
                    "id": f"sock_{name}",
                    "service": name,
                    "severity": "CRITICAL",
                    "title": "Docker Socket Mounted (Host Takeover Risk)",
                    "explain": f"`{name}` mounts `/var/run/docker.sock`. If an attacker compromises this container, they immediately gain root control over the entire host server.",
                    "fix_label": f"Remove `/var/run/docker.sock` mount from `{name}`",
                    "type": "docker_sock",
                    "value": v,
                }
                findings.append(risk)
                service_risks.append(risk)

        # 3. Check Privileged mode
        if privileged:
            risk = {
                "id": f"priv_{name}",
                "service": name,
                "severity": "HIGH",
                "title": "Privileged Container Mode Enabled",
                "explain": f"`{name}` runs with `privileged: true`, disabling container isolation and allowing easy container escape.",
                "fix_label": f"Disable `privileged: true` on `{name}`",
                "type": "privileged",
                "value": True,
            }
            findings.append(risk)
            service_risks.append(risk)

        # 4. Check Hardcoded Secrets
        env_items = (
            env.items()
            if isinstance(env, dict)
            else [e.split("=", 1) for e in env if "=" in str(e)]
        )
        for k, v in env_items:
            if SECRET_PATTERN.search(str(k)) and not str(v).startswith("${"):
                risk = {
                    "id": f"secret_{name}_{k}",
                    "service": name,
                    "severity": "HIGH",
                    "title": f"Hardcoded Secret in `{k}`",
                    "explain": f"`{name}` stores `{k}` in plaintext inside the config file. Anyone with repo access or log leaks gets credentials.",
                    "fix_label": f"Replace `{k}` in `{name}` with `${{{k}}}` env reference",
                    "type": "secret",
                    "value": k,
                }
                findings.append(risk)
                service_risks.append(risk)

        nodes[name] = {
            "exposed": is_exposed,
            "risks": service_risks,
            "depends": depends,
        }

        if is_exposed:
            edges.append(("INTERNET", name, "exposed"))
        for dep in depends:
            if dep in services:
                edges.append((name, dep, "internal"))

    return nodes, edges, findings


def apply_fixes(data, active_fix_ids, findings):
    patched = copy.deepcopy(data)
    services = patched.get("services", {})
    for f in findings:
        if f["id"] not in active_fix_ids:
            continue
        svc = services.get(f["service"], {})
        if f["type"] == "db_port" and "ports" in svc:
            svc["ports"] = [p for p in svc["ports"] if str(p) != f["value"]]
            if not svc["ports"]:
                del svc["ports"]
        elif f["type"] == "docker_sock" and "volumes" in svc:
            svc["volumes"] = [v for v in svc["volumes"] if "docker.sock" not in str(v)]
            if not svc["volumes"]:
                del svc["volumes"]
        elif f["type"] == "privileged":
            svc.pop("privileged", None)
        elif f["type"] == "secret" and "environment" in svc:
            key = f["value"]
            if isinstance(svc["environment"], dict):
                svc["environment"][key] = f"${{{key}}}"
            elif isinstance(svc["environment"], list):
                svc["environment"] = [
                    f"{key}=${{{key}}}" if str(e).startswith(f"{key}=") else e
                    for e in svc["environment"]
                ]
    return patched


def build_dot_graph(nodes, edges):
    dot = [
        "digraph G {",
        "  rankdir=LR;",
        '  node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=11];',
    ]
    dot.append(
        '  "INTERNET" [label="🌐 Public Internet", fillcolor="#1f2937", fontcolor="white", shape=ellipse];'
    )

    for name, info in nodes.items():
        risk_count = len(info["risks"])
        if risk_count > 0:
            color = "#fee2e2"
            border = "#dc2626"
            label = f"{name}\\n⚠️ {risk_count} Risk(s)"
        else:
            color = "#dcfce7"
            border = "#16a34a"
            label = f"{name}\\n✅ Hardened"
        dot.append(
            f'  "{name}" [label="{label}", fillcolor="{color}", color="{border}", penwidth=2];'
        )

    for src, dst, kind in edges:
        dst_has_risk = len(nodes.get(dst, {}).get("risks", [])) > 0
        if src == "INTERNET" and dst_has_risk:
            dot.append(
                f'  "{src}" -> "{dst}" [color="#dc2626", penwidth=2.5, label="ATTACK PATH", fontcolor="#dc2626", fontsize=9];'
            )
        elif dst_has_risk:
            dot.append(
                f'  "{src}" -> "{dst}" [color="#f97316", penwidth=2, style=dashed];'
            )
        else:
            dot.append(f'  "{src}" -> "{dst}" [color="#6b7280"];')

    dot.append("}")
    return "\n".join(dot)


# --- UI LAYOUT ---
st.title("🛡️ SignalPath: Attack-Path Simulator")
st.caption(
    "Cut through config noise. Spot real breach paths, understand the impact, and test fixes before touching production."
)

with st.sidebar:
    st.header("1. Load Infrastructure")
    mode = st.radio(
        "Input Source", ["Use Vulnerable Demo Stack", "Upload docker-compose.yml"]
    )
    raw_yaml = DEMO_YAML
    if mode == "Upload docker-compose.yml":
        uploaded = st.file_uploader("Upload YAML", type=["yml", "yaml"])
        if uploaded:
            raw_yaml = uploaded.read().decode("utf-8")
    else:
        raw_yaml = st.text_area("Edit Demo YAML live:", DEMO_YAML, height=300)

try:
    base_data = yaml.safe_load(raw_yaml)
    if not isinstance(base_data, dict):
        raise ValueError("Expected a YAML mapping at the root.")
except Exception as e:
    st.error(f"Invalid YAML: {e}")
    st.stop()

_, _, initial_findings = analyze_compose(base_data)

# Interactive "What-If" Fix Simulator
with st.sidebar:
    st.header("2. Simulate Fixes (What-If)")
    st.write("Toggle fixes below to see attack paths break in real time:")
    selected_fixes = []
    for f in initial_findings:
        if st.checkbox(f["fix_label"], key=f["id"]):
            selected_fixes.append(f["id"])

patched_data = apply_fixes(base_data, selected_fixes, initial_findings)
nodes, edges, remaining_findings = analyze_compose(patched_data)

# Top Metrics
c1, c2, c3 = st.columns(3)
c1.metric("Config Lines (Noise)", len(raw_yaml.splitlines()))
c2.metric(
    "Active Security Risks (Signal)",
    len(remaining_findings),
    delta=len(remaining_findings) - len(initial_findings),
    delta_color="inverse",
)
score = max(0, 100 - len(remaining_findings) * 20)
c3.metric("Security Posture Score", f"{score}/100")

st.divider()

col_graph, col_details = st.columns([1.3, 1])

with col_graph:
    st.subheader("📍 Live Attack-Path Map")
    st.graphviz_chart(build_dot_graph(nodes, edges), use_container_width=True)

with col_details:
    st.subheader("🧠 Plain-English Risk Breakdown")
    if not remaining_findings:
        st.success(
            "All detected attack paths have been neutralized! Your stack is ready to deploy."
        )
    else:
        for f in remaining_findings:
            badge = "🔴" if f["severity"] == "CRITICAL" else "🟠"
            with st.expander(
                f"{badge} [{f['severity']}] {f['title']} ({f['service']})",
                expanded=True,
            ):
                st.write(f["explain"])

st.divider()
st.subheader("🛠️ Respond: Patched `docker-compose.yml`")
patched_yaml_str = yaml.dump(patched_data, sort_keys=False)
st.code(patched_yaml_str, language="yaml")
st.download_button(
    "⬇️ Download Patched docker-compose.yml",
    patched_yaml_str,
    file_name="docker-compose.patched.yml",
    mime="text/yaml",
)
