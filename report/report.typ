// Pentest-style client report, rendered from the orchestrator's run data plus manual findings.
// typst compile --input data=latest.json --input manual=manual.json report/report.typ report.pdf
#let data = json(sys.inputs.at("data", default: "latest.json"))
#let manual = json(sys.inputs.at("manual", default: "manual.json"))
#let stats = data.stats
#let autofind = data.findings

#set page(paper: "a4", margin: (x: 2cm, y: 2.2cm), numbering: "1",
  header: context if counter(page).get().first() > 1 [#set text(8pt, fill: gray); lab.test attack surface assessment #h(1fr) Showcase: lab targets only])
#set text(font: ("Libertinus Serif", "New Computer Modern"), size: 10pt)
#set heading(numbering: "1.1")
#show heading.where(level: 1): it => block(above: 1.4em, below: 0.8em, text(14pt, weight: "bold", it))
#let sevcolor(s) = (critical: rgb("#7a0000"), high: rgb("#c92a2a"), medium: rgb("#e67700"), low: rgb("#1971c2"), info: gray).at(s, default: gray)
#let pill(s) = box(fill: sevcolor(s), inset: (x: 4pt, y: 2pt), radius: 2pt, text(white, 7.5pt, weight: "bold", upper(s)))

#align(center)[
  #v(4cm)
  #text(22pt, weight: "bold")[Attack Surface and Penetration Test Report]
  #v(0.4cm)
  #text(13pt)[lab.test (OWASP Juice Shop, OWASP crAPI)]
  #v(0.8cm)
  #text(10pt, fill: gray)[Showcase engagement against targets deployed by this project. Not a client result.]
  #v(0.3cm)
  #text(10pt)[Run #stats.run, generated #data.generated.slice(0, 10)]
]
#pagebreak()

= Executive summary
#let pcount(p) = autofind.filter(f => f.priority == p).len()
- Scope: `*.lab.test` and `10.30.0.0/24`. Automated discovery found #stats.hosts hostnames on #stats.ips addresses, #stats.open_ports open ports and #stats.web_services web services.
- Automated scanning produced #stats.raw_findings raw results, merged into #stats.findings findings: #pcount("P1") P1, #pcount("P2") P2, #pcount("P3") P3, #pcount("P4") P4.
- Manual testing confirmed #manual.len() exploitable issues, #manual.filter(m => m.severity == "critical").len() of them critical: full account takeover and data exposure without valid credentials.
- Fix first: the manual findings below, then the exposed internal services (database, mail UI, direct API access).

= Scope and method
- *In scope:* the lab zone `lab.test`, network `10.30.0.0/24`. The orchestrator drops anything else before a packet is sent.
- *Automated:* DNS brute force (dnsx), port scan (naabu, connect), service versions (Nmap), web probe (httpx), templates (nuclei), spider and time-boxed active scan (OWASP ZAP).
- *Prioritization:* CVSS for severity, FIRST EPSS for exploit likelihood, CISA KEV for known exploitation, plus a weight for services that should not be reachable.
- *Manual:* targeted testing of authentication, authorization and injection with scripted, repeatable requests (`scripts/manual_tests.py`).
- *Timing:* full automated run in #calc.round(stats.seconds) s.

= Manual findings
#for (i, m) in manual.enumerate() [
  == #m.title
  #pill(m.severity) #h(4pt) CVSS #m.cvss #h(8pt) #m.asset #h(8pt) #m.cwe
  #v(2pt)
  *Impact.* #m.impact

  *Reproduction.*
  #for s in m.steps [- #s]

  *Evidence.* #raw(m.evidence, block: true)
  *Fix.* #m.fix
]

= Automated findings
#table(
  columns: (auto, auto, 1fr, auto, auto),
  stroke: 0.4pt + luma(200),
  inset: 4pt,
  table.header([*P*], [*Severity*], [*Finding*], [*Asset*], [*Score*]),
  ..autofind.slice(0, calc.min(autofind.len(), 40)).map(f => (
    [#f.priority], pill(f.severity), [#f.title #text(7.5pt, fill: gray)[(#f.sources.join(", ")#if f.at("instances", default: 1) > 1 [, #f.instances URLs])]], [#text(8pt)[#f.host:#f.port]], [#calc.round(f.score, digits: 1)],
  )).flatten()
)

= Attack surface
#table(
  columns: (1fr, auto, 1fr),
  stroke: 0.4pt + luma(200),
  inset: 4pt,
  table.header([*URL*], [*Status*], [*Title / technology*]),
  ..data.web.map(w => ([#text(8pt)[#w.url]], [#w.status], [#text(8pt)[#w.at("title", default: none) #if w.at("tech", default: none) != none [(#w.tech.join(", "))]]])).flatten()
)
