"""Writes docs/diagrams/architecture.drawio (9 pages). Run: python scripts/generate_diagrams.py
Export: draw.io -x -f png -p <page, from 1> -o docs/diagrams/<n>.png docs/diagrams/architecture.drawio
"""

import pathlib
from xml.sax.saxutils import escape

OUT = pathlib.Path(__file__).resolve().parent.parent / "docs" / "diagrams" / "architecture.drawio"

# One color meaning on every page
OURS = "#1971C2"  # built in this repo
EXT = "#E8590C"  # outside systems and people's tools
DATA = "#2B8A3E"  # data stores, queues, caches
INFRA = "#495057"  # hosting, CI, network
RED = "#C92A2A"  # failure path
GREY = "#868E96"
FILL = {OURS: "#E7F5FF", EXT: "#FFF4E6", DATA: "#EBFBEE", INFRA: "#F1F3F5", RED: "#FFF5F5"}

# AWS architecture icon colors (official categories)
AWS_COMPUTE = "#ED7100"
AWS_DB = "#C925D1"
AWS_STORAGE = "#7AA116"
AWS_NET = "#8C4FFF"
AWS_SEC = "#DD344C"
AWS_MGMT = "#E7157B"
AWS_APP = "#E7157B"


class Page:
    def __init__(self, key, name, w=1500, h=900):
        self.key, self.name, self.w, self.h = key, name, w, h
        self.cells, self.n = [], 1

    def id(self):
        self.n += 1
        return f"{self.key}{self.n}"

    def add(self, style, value="", x=0, y=0, w=120, h=60, parent="1", edge=False, src=None, tgt=None, points=None):
        cid = self.id()
        a = f'id="{cid}" value="{escape(value, {chr(34): "&quot;"})}" style="{style}" parent="{parent}"'
        if edge:
            a += ' edge="1"' + (f' source="{src}"' if src else "") + (f' target="{tgt}"' if tgt else "")
            pts = ""
            if points:
                pts = '<Array as="points">' + "".join(f'<mxPoint x="{px}" y="{py}"/>' for px, py in points) + "</Array>"
            geo = f'<mxGeometry relative="1" as="geometry">{pts}</mxGeometry>'
        else:
            a += ' vertex="1"'
            geo = f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/>'
        self.cells.append(f"<mxCell {a}>{geo}</mxCell>")
        return cid

    def title(self, text, sub=""):
        self.add("text;html=1;fontSize=20;fontStyle=1;align=left;verticalAlign=middle;", text, 40, 16, 1000, 32)
        if sub:
            self.add(
                "text;html=1;fontSize=12;fontColor=#495057;align=left;verticalAlign=middle;", sub, 40, 46, 1300, 22
            )

    def box(self, label, x, y, w, h, color, bold=False, size=12):
        return self.add(
            f"rounded=1;arcSize=8;html=1;whiteSpace=wrap;fillColor={FILL.get(color, '#FFFFFF')};strokeColor={color};"
            f"strokeWidth=1.5;fontSize={size};{'fontStyle=1;' if bold else ''}",
            label,
            x,
            y,
            w,
            h,
        )

    def db(self, label, x, y, w=120, h=74, color=DATA):
        return self.add(
            f"shape=cylinder3;boundedLbl=1;backgroundOutline=1;size=10;html=1;whiteSpace=wrap;fillColor={FILL[color]};"
            f"strokeColor={color};strokeWidth=1.5;fontSize=11;",
            label,
            x,
            y,
            w,
            h,
        )

    def queue(self, label, x, y, w=150, h=48):
        return self.add(
            f"shape=mxgraph.basic.layered_rect;dx=8;html=1;whiteSpace=wrap;fillColor={FILL[DATA]};strokeColor={DATA};"
            "strokeWidth=1.5;fontSize=11;",
            label,
            x,
            y,
            w,
            h,
        )

    def redis(self, label, x, y, size=54):
        # Official Redis logo shape from the draw.io "mscae" / "cisco" set is not stable; use the AWS ElastiCache icon.
        return self.aws("elasticache_for_redis", label, x, y, AWS_DB, size)

    def group(self, label, x, y, w, h, color, dashed=True):
        return self.add(
            f"rounded=1;arcSize=3;html=1;fillColor=none;{'dashed=1;' if dashed else ''}strokeColor={color};strokeWidth=2;"
            f"verticalAlign=top;align=left;spacingLeft=10;spacingTop=4;fontStyle=1;fontColor={color};fontSize=12;",
            label,
            x,
            y,
            w,
            h,
        )

    def aws_group(self, kind, label, x, y, w, h, stroke, dashed=False):
        icons = {
            "cloud": "group_aws_cloud_alt",
            "region": "group_region",
            "vpc": "group_vpc2",
            "public": "group_security_group",
            "private": "group_security_group",
            "az": None,
        }
        icon = icons.get(kind)
        style = (
            f"points=[];outlineConnect=0;html=1;whiteSpace=wrap;fontSize=12;fontStyle=1;container=1;collapsible=0;"
            f"recursiveResize=0;shape=mxgraph.aws4.group;grIcon=mxgraph.aws4.{icon};strokeColor={stroke};fillColor=none;"
            f"verticalAlign=top;align=left;spacingLeft=30;fontColor={stroke};{'dashed=1;' if dashed else 'dashed=0;'}"
            if icon
            else f"rounded=0;html=1;fillColor=none;dashed=1;strokeColor={stroke};verticalAlign=top;align=center;fontColor={stroke};fontSize=12;fontStyle=1;"
        )
        return self.add(style, label, x, y, w, h)

    def aws(self, res, label, x, y, color, size=54):
        return self.add(
            f"sketch=0;outlineConnect=0;fontColor=#232F3E;gradientColor=none;fillColor={color};strokeColor=#ffffff;dashed=0;"
            f"verticalLabelPosition=bottom;verticalAlign=top;align=center;html=1;fontSize=11;fontStyle=0;aspect=fixed;"
            f"shape=mxgraph.aws4.resourceIcon;resIcon=mxgraph.aws4.{res};labelBackgroundColor=#FFFFFF;",
            label,
            x,
            y,
            size,
            size,
        )

    def person(self, label, x, y):
        return self.add(
            "shape=umlActor;verticalLabelPosition=bottom;verticalAlign=top;html=1;outlineConnect=0;fontSize=12;"
            "strokeColor=#343A40;fillColor=#FFFFFF;",
            label,
            x,
            y,
            30,
            56,
        )

    def arrow(self, s, t, label="", color=GREY, dashed=False, points=None, both=False):
        return self.add(
            f"edgeStyle=orthogonalEdgeStyle;rounded=1;html=1;endArrow=block;endFill=1;strokeColor={color};strokeWidth=1.5;"
            f"fontSize=10;labelBackgroundColor=#FFFFFF;{'dashed=1;' if dashed else ''}{'startArrow=block;startFill=1;' if both else ''}",
            label,
            edge=True,
            src=s,
            tgt=t,
            points=points,
        )

    def line(self, s, t, label=""):
        return self.add(
            f"endArrow=none;html=1;strokeColor={GREY};fontSize=10;labelBackgroundColor=#FFFFFF;",
            label,
            edge=True,
            src=s,
            tgt=t,
        )

    def text(self, label, x, y, w=300, h=24, size=11, bold=False, color="#212529", align="left"):
        return self.add(
            f"text;html=1;whiteSpace=wrap;align={align};verticalAlign=middle;fontSize={size};fontColor={color};"
            f"{'fontStyle=1;' if bold else ''}",
            label,
            x,
            y,
            w,
            h,
        )

    def legend(self, x, y):
        self.text("Legend", x, y, 120, 20, 12, True)
        for i, (c, t) in enumerate(
            [
                (OURS, "Built in this repo"),
                (EXT, "Outside system / user tool"),
                (DATA, "Data store / queue / cache"),
                (INFRA, "Hosting / CI / network"),
                (RED, "Failure path"),
            ]
        ):
            self.add(
                f"rounded=1;html=1;fillColor={FILL[c]};strokeColor={c};strokeWidth=1.5;", "", x, y + 26 + i * 22, 16, 14
            )
            self.text(t, x + 24, y + 21 + i * 22, 190, 22, 11)

    def table(self, title, fields, x, y, color=DATA, w=240):
        h = 26 + 16 * len(fields)
        cid = self.add(
            f"swimlane;fontStyle=1;startSize=26;fillColor={FILL.get(color, '#fff')};strokeColor={color};html=1;fontSize=12;",
            title,
            x,
            y,
            w,
            h,
        )
        self.add(
            "text;html=1;align=left;verticalAlign=top;spacingLeft=6;fontSize=10;whiteSpace=wrap;",
            "<br>".join(fields),
            0,
            26,
            w,
            h - 26,
            parent=cid,
        )
        return cid

    def az(self, path, label, x, y, size=50):
        return self.add(
            f"image;aspect=fixed;html=1;points=[];align=center;fontSize=11;image=img/lib/azure2/{path}.svg;"
            "verticalLabelPosition=bottom;verticalAlign=top;labelBackgroundColor=#FFFFFF;",
            label,
            x,
            y,
            size,
            size,
        )

    def phone(self, label, x, y, color=OURS):
        return self.add(
            f"shape=mxgraph.android.phone2;strokeWidth=2;html=1;fillColor={FILL[color]};strokeColor={color};"
            "verticalLabelPosition=bottom;verticalAlign=top;fontSize=11;whiteSpace=wrap;",
            label,
            x,
            y,
            50,
            90,
        )

    def state(self, label, x, y, color=OURS, w=150, h=50):
        return self.add(
            f"rounded=1;arcSize=30;html=1;whiteSpace=wrap;fillColor={FILL[color]};strokeColor={color};fontSize=11;",
            label,
            x,
            y,
            w,
            h,
        )

    def dot(self, x, y):
        return self.add("ellipse;html=1;fillColor=#212529;strokeColor=none;", "", x, y, 20, 20)

    def xml(self):
        edges = [c for c in self.cells if 'edge="1"' in c]
        others = [c for c in self.cells if 'edge="1"' not in c]
        body = '<mxCell id="0"/><mxCell id="1" parent="0"/>' + "".join(edges + others)
        return (
            f'<diagram id="{self.key}" name="{escape(self.name)}"><mxGraphModel dx="{self.w}" dy="{self.h}" grid="1" gridSize="10" '
            f'guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="{self.w}" '
            f'pageHeight="{self.h}" math="0" shadow="0"><root>{body}</root></mxGraphModel></diagram>'
        )


pages = []


def msg(p, xs, a, b, label, y, color="#212529"):
    p.add(
        f"endArrow=block;endFill=1;html=1;strokeColor={color};fontSize=10;labelBackgroundColor=#FFFFFF;verticalAlign=bottom;fontColor={color};",
        label,
        edge=True,
    )
    p.cells[-1] = p.cells[-1].replace(
        '<mxGeometry relative="1" as="geometry"></mxGeometry>',
        f'<mxGeometry relative="1" as="geometry"><mxPoint x="{xs[a]}" y="{y}" as="sourcePoint"/><mxPoint x="{xs[b]}" y="{y}" as="targetPoint"/></mxGeometry>'
        if a != b
        # A call to itself: a short loop to the right of the lifeline.
        else f'<mxGeometry relative="1" as="geometry"><mxPoint x="{xs[a]}" y="{y - 8}" as="sourcePoint"/><mxPoint x="{xs[a]}" y="{y + 8}" as="targetPoint"/>'
        f'<Array as="points"><mxPoint x="{xs[a] + 40}" y="{y - 8}"/><mxPoint x="{xs[a] + 40}" y="{y + 8}"/></Array></mxGeometry>',
    )


def lifelines(p, cols, top=90, gap=270, x0=60, height=780):
    xs = []
    for i, (n, c) in enumerate(cols):
        x = x0 + i * gap
        xs.append(x + 90)
        p.box(f"<b>{n}</b>", x, top, 180, 40, c)
        p.add(
            f"line;strokeWidth=1;direction=south;html=1;dashed=1;strokeColor={GREY};", "", x + 89, top + 40, 2, height
        )
    return xs



# 1 Context
p = Page("ctx", "1 System context", 1500, 620)
p.title("System context", "Continuous attack surface scanning of authorized targets, with ticketing and reports")
sec = p.person("Security engineer", 80, 130)
dev = p.person("Developer", 80, 380)
sys_ = p.box("<b>Scanning platform</b><br>discover, scan, rank,<br>ticket, report", 560, 230, 280, 110, OURS, size=13)
targets = p.box("Authorized targets<br>(lab: Juice Shop, crAPI)<br>scope: *.lab.test, 10.30.0.0/24", 1120, 130, 260, 80, EXT)
slackjira = p.box("Slack + Jira", 1120, 300, 180, 60, EXT)
intel = p.box("EPSS (FIRST),<br>CISA KEV", 1120, 430, 180, 60, EXT)
p.arrow(sec, sys_, "set scope, read findings")
p.arrow(dev, sys_, "fix, rescan", dashed=True)
p.arrow(sys_, targets, "scan (in scope only)")
p.arrow(sys_, slackjira, "P1/P2 findings")
p.arrow(intel, sys_, "exploit intel", color=DATA)
pages.append(p)

# 2 Containers
p = Page("cont", "2 Containers", 1800, 820)
p.title("Containers", "Rust orchestrator runs the known tools as workers; findings normalized, ranked, ticketed")
orch = p.box("<b>orchestrator</b> (Rust)<br>scope, stages, normalize,<br>dedupe, rank, lifecycle", 60, 320, 240, 110, OURS)
p.group("Workers (subprocess in the lab, Fargate task in AWS)", 360, 220, 640, 320, INFRA)
for i, t in enumerate(["dnsx", "naabu", "Nmap", "httpx", "nuclei", "ZAP"]):
    p.box(t, 400 + (i % 3) * 200, 290 + (i // 3) * 110, 160, 60, GREY)
targets = p.box("<b>Targets</b><br>Juice Shop, crAPI<br>(isolated lab net)", 1080, 250, 220, 90, EXT)
pg = p.db("Postgres<br>assets + findings", 360, 600, 170, 90)
dojo = p.box("<b>DefectDojo</b><br>tickets", 600, 610, 180, 70, EXT)
rep = p.box("<b>Report</b> (Typst PDF)<br>+ run JSON", 840, 610, 200, 70, OURS)
intel = p.box("EPSS, KEV<br>(egress only)", 1080, 410, 180, 60, EXT)
p.arrow(orch, p.box("", 360, 360, 1, 1, INFRA), "run + parse", dashed=True)
p.arrow(orch, targets, "scan in scope", points=[(320, 295)])
p.arrow(orch, pg, "")
p.arrow(orch, dojo, "reimport", points=[(200, 610)])
p.arrow(orch, rep, "", points=[(230, 660)])
p.arrow(intel, orch, "", color=DATA, points=[(1070, 440), (330, 440)])
pages.append(p)

# 3 Deployment
p = Page("dep", "3 Deployment", 1600, 720)
p.title("Deployment (AWS target)", "Step Functions schedules Fargate scan tasks; findings to S3, RDS and Athena; alerts via EventBridge")
p.group("VPC", 40, 100, 1000, 560, INFRA)
p.box("Public subnet<br>NAT gateway", 80, 170, 200, 60, INFRA)
p.group("Private subnets", 320, 150, 680, 220, OURS)
p.box("Step Functions", 360, 210, 180, 60, OURS)
p.box("ECS Fargate<br>scan tasks", 580, 210, 180, 60, OURS)
p.db("RDS Postgres", 800, 190, 160, 90)
p.box("Athena", 360, 300, 160, 50, INFRA)
p.box("EventBridge bus<br>-> Slack, Jira", 580, 300, 200, 50, EXT)
p.db("S3 (KMS)<br>results, OCSF history", 80, 420, 200, 90)
p.box("Authorized targets<br>(customer domains, in scope)", 1100, 300, 240, 70, EXT)
pages.append(p)

# 4 Data flow
p = Page("df", "4 Data flow", 1800, 440)
p.title("Data flow: a web service to a ranked finding")
prev = None
for i, (t, c) in enumerate([("httpx: live URL", OURS), ("nuclei + ZAP", GREY), ("raw results", GREY), ("normalize to<br>one model", OURS),
                            ("dedupe by<br>fingerprint", OURS), ("EPSS + KEV<br>+ exposure", DATA), ("P1-P4 score", OURS), ("Postgres +<br>DefectDojo + PDF", OURS)]):
    b = p.box(t, 20 + i * 220, 170, 190, 70, c)
    if prev:
        p.arrow(prev, b, "")
    prev = b
pages.append(p)

# 5 Sequence
p = Page("seq", "5 Sequence", 1800, 820)
p.title("Sequence: one scan run, with scope and failure handling")
xs = lifelines(p, [("Scheduler", INFRA), ("Orchestrator", OURS), ("Resolver", INFRA), ("Workers", GREY), ("DefectDojo", EXT)], gap=320, height=700)
y = 160
for a, b, label in [(0, 1, "start run"), (1, 2, "resolve candidates (brute force)"), (2, 1, "names + IPs"),
                    (1, 1, "scope check: drop out-of-scope"), (1, 3, "naabu, Nmap, httpx, nuclei, ZAP"), (3, 1, "raw results"),
                    (1, 1, "normalize, dedupe, rank"), (1, 4, "reimport (close fixed)")]:
    msg(p, xs, a, b, label, y)
    y += 48
y += 10
p.text("<b>Failure handling</b>", 60, y, 300, 24, color=RED)
for a, b, label in [(3, 1, "ZAP budget reached -> stop scan, keep findings"), (3, 1, "a worker errors -> logged, run continues"), (2, 1, "EPSS/KEV down -> rank on CVSS only")]:
    y += 42
    msg(p, xs, a, b, label, y, RED)
pages.append(p)

# 6 Use cases
p = Page("uc", "6 Use cases", 1300, 600)
p.title("Use cases")
sec = p.person("Security engineer", 80, 150)
dev = p.person("Developer", 80, 420)
p.group("Platform", 320, 90, 700, 480, OURS)
uc = {}
for i, (k, label) in enumerate([("scope", "Set authorized scope"), ("scan", "Run / schedule a scan"), ("triage", "Triage ranked findings"),
                                ("ticket", "Get tickets in Jira"), ("report", "Export a PDF report"), ("rescan", "Confirm a fix")]):
    uc[k] = p.add("ellipse;whiteSpace=wrap;html=1;fillColor=#E7F5FF;strokeColor=#1971C2;fontSize=12;", label, 400 + (i % 2) * 300, 130 + (i // 2) * 130, 240, 56)
for k in ("scope", "scan", "triage", "report"):
    p.line(sec, uc[k])
for k in ("ticket", "rescan"):
    p.line(dev, uc[k])
pages.append(p)

# 7 Modules
p = Page("mod", "7 Modules", 1400, 520)
p.title("Modules")
m = {}
for k, label, x, y, c in [("main", "main.rs<br>pipeline, ZAP, DefectDojo", 60, 120, OURS), ("scope", "scope.rs<br>domain + network checks", 60, 300, OURS),
                          ("tools", "tools.rs<br>runners + 6 parsers", 420, 120, OURS), ("model", "model.rs<br>finding, fingerprint, dedupe", 420, 300, OURS),
                          ("intel", "intel.rs<br>EPSS, KEV, scoring", 780, 120, OURS), ("mig", "migrations/<br>assets, findings, runs", 780, 300, GREY),
                          ("report", "report/report.typ", 1120, 120, OURS)]:
    m[k] = p.box(label, x, y, 260, 60, c)
for a_, b_ in [("main", "scope"), ("main", "tools"), ("tools", "model"), ("main", "intel")]:
    p.arrow(m[a_], m[b_], "")
pages.append(p)

# 8 Data model
p = Page("erd", "8 Data model", 1400, 520)
p.title("Data model")
p.table("run", ["id PK", "started_at, finished_at", "stats jsonb"], 60, 100)
p.table("asset", ["(host, port) PK", "ip, service, version", "first_seen, last_seen"], 60, 320)
p.table("finding", ["fingerprint PK", "host, port, path, issue_key", "severity, cvss, cwe, cves[]", "sources[], evidence, remediation",
                    "epss, kev, priority, score", "status (open/fixed), reopened", "first_seen, last_seen, last_run FK"], 480, 100)
p.table("partial index", ["finding_open_priority", "(priority, score DESC) WHERE open"], 900, 360, color=DATA)
pages.append(p)

# 9 State machines
p = Page("st", "9 State machines", 1400, 520)
p.title("State machines", "A finding across runs, and a ZAP scan's budget")
d = p.dot(40, 165)
s1 = p.state("new", 90, 150, DATA)
s2 = p.state("open", 320, 150)
s3 = p.state("fixed", 560, 150)
p.arrow(d, s1, "seen")
p.arrow(s1, s2, "next run, seen")
p.arrow(s2, s2, "seen again", points=[(395, 110), (450, 110)])
p.arrow(s2, s3, "not seen in a run")
p.arrow(s3, s2, "seen again: reopened++", dashed=True, points=[(635, 220), (395, 220)])
z0 = p.dot(40, 385)
z1 = p.state("spider", 90, 370)
z2 = p.state("active scan", 340, 370, DATA)
z3 = p.state("done", 600, 370)
z4 = p.state("stopped (budget)", 840, 370, RED)
p.arrow(z0, z1, "")
p.arrow(z1, z2, "passive settles")
p.arrow(z2, z3, "100%")
p.arrow(z2, z4, "time budget reached")
pages.append(p)

OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text('<mxfile host="generate_diagrams.py">' + "".join(pg.xml() for pg in pages) + "</mxfile>\n", encoding="utf-8")
print(f"{OUT}: {len(pages)} pages")
