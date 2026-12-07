// Cyber Shield AI — Graduation Project Documentation builder (docx-js)
const fs = require("fs");
const path = require("path");
const {
  Document, Packer, Paragraph, TextRun, HeadingLevel, AlignmentType,
  ImageRun, Table, TableRow, TableCell, WidthType, BorderStyle, ShadingType,
  TableOfContents, PageBreak, PageNumber, Header, Footer, LevelFormat, TabStopType, TabStopPosition,
} = require("docx");

const IMG = path.join(__dirname, "images");
const ACCENT = "0B61C2", DARK = "0B1E3A", GREY = "55607A", GREEN = "1F7D49";

// ---------- helpers ----------
function t(text, o = {}) { return new TextRun({ text, font: "Calibri", size: 22, ...o }); }
function p(text, o = {}) {
  return new Paragraph({ spacing: { after: 160, line: 360 }, alignment: AlignmentType.JUSTIFIED,
    children: Array.isArray(text) ? text : [t(text)], ...o });
}
function h1(text) { return new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun({ text })] }); }
function h2(text) { return new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun({ text })] }); }
function h3(text) { return new Paragraph({ heading: HeadingLevel.HEADING_3, children: [new TextRun({ text })] }); }
function bullet(text, o = {}) {
  return new Paragraph({ numbering: { reference: "bullets", level: 0 }, spacing: { after: 90, line: 330 },
    children: Array.isArray(text) ? text : [t(text)], ...o });
}
function num(text) {
  return new Paragraph({ numbering: { reference: "nums", level: 0 }, spacing: { after: 90, line: 330 }, children: [t(text)] });
}
function b(text) { return t(text, { bold: true }); }
function pageBreak() { return new Paragraph({ children: [new PageBreak()] }); }

let figN = 0;
const figList = [];
function figure(file, caption, w = 590) {
  figN++;
  figList.push({ n: figN, caption });
  const h = Math.round(w * 556 / 800);
  const data = fs.readFileSync(path.join(IMG, file));
  return [
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 120, after: 40 },
      children: [new ImageRun({ type: "jpg", data, transformation: { width: w, height: h } })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 160 },
      children: [new TextRun({ text: `Figure ${figN}. ${caption}`, italics: true, size: 18, color: GREY, font: "Calibri" })] }),
  ];
}

function code(lines) {
  return lines.map((ln, i) => new Paragraph({
    spacing: { after: i === lines.length - 1 ? 140 : 0, line: 240 },
    shading: { type: ShadingType.CLEAR, fill: "F3F5F8" },
    border: { left: { style: BorderStyle.SINGLE, size: 18, color: ACCENT, space: 6 } },
    children: [new TextRun({ text: ln || " ", font: "Consolas", size: 18, color: "1A2238" })],
  }));
}

function makeTable(header, rows, widths) {
  const total = widths.reduce((a, b) => a + b, 0);
  function cell(text, w, opts = {}) {
    return new TableCell({ width: { size: w, type: WidthType.DXA },
      shading: opts.head ? { type: ShadingType.CLEAR, fill: ACCENT } : (opts.alt ? { type: ShadingType.CLEAR, fill: "EEF3FA" } : undefined),
      margins: { top: 40, bottom: 40, left: 90, right: 90 },
      children: [new Paragraph({ children: [new TextRun({ text: String(text), bold: !!opts.head,
        color: opts.head ? "FFFFFF" : "1A2238", size: 19, font: "Calibri" })] })] });
  }
  const headRow = new TableRow({ tableHeader: true, children: header.map((hh, i) => cell(hh, widths[i], { head: true })) });
  const bodyRows = rows.map((r, ri) => new TableRow({ children: r.map((c, i) => cell(c, widths[i], { alt: ri % 2 === 1 })) }));
  return new Table({ columnWidths: widths, width: { size: total, type: WidthType.DXA }, rows: [headRow, ...bodyRows] });
}

// a boxed use-case specification
function useCase(title, rows) {
  return [ new Paragraph({ spacing: { before: 120, after: 60 }, children: [t(title, { bold: true, color: ACCENT, size: 22 })] }),
    makeTable(["Field", "Description"], rows, [2000, 7360]),
    new Paragraph({ spacing: { after: 140 }, children: [t("")] }) ];
}

// ====================================================================
// BODY
// ====================================================================
const body = [];

// ============================================================ CH 1
body.push(h1("Chapter 1: Introduction"));
body.push(h2("1.1 Background"));
body.push(p("Software has become the connective tissue of modern life. Banking, healthcare, education, commerce, and government services all run on code and are reached through websites and web applications. As the amount of software in the world grows, so does its attack surface: every feature, form, dependency, and server setting is a potential entry point for an attacker. Security vulnerabilities — flaws that let an attacker read data they should not, take control of a system, or disrupt a service — are discovered and exploited daily, and the cost of a single breach can be measured in millions and in lost trust."));
body.push(p("The security community has standardised how these flaws are described. The Common Weakness Enumeration (CWE) is a community-maintained catalogue of software and hardware weakness types, each with a stable identifier such as CWE-89 (SQL Injection) or CWE-79 (Cross-Site Scripting). The OWASP Top 10 distils the most critical web application risks into a widely taught list. Together, CWE and OWASP give developers a shared vocabulary for talking about and prioritising security problems. Cyber Shield AI maps every finding it reports to a CWE identifier so that its output connects directly to this established body of knowledge and can be verified against authoritative references."));
body.push(p("Two broad families of tools help find these flaws. Static Application Security Testing (SAST) analyses the source code itself, without running it, looking for dangerous patterns — much like proof-reading a recipe to catch mistakes before cooking. Dynamic Application Security Testing (DAST) tests a running application from the outside, sending real requests and observing responses — like inspecting a finished building while it stands. Each family finds problems the other cannot, which is why mature security programmes use both. A recurring theme of this report is that Cyber Shield AI unifies both families and layers artificial intelligence on top of them."));

body.push(h2("1.2 Problem Statement"));
body.push(p("Despite the abundance of security tooling, a real gap remains for the people who arguably need help the most — independent developers, students, and small teams without a dedicated security specialist. Three problems stand out:"));
body.push(bullet([b("Expertise barrier. "), t("Professional scanners assume a security specialist will interpret their output. Without one, the raw results — long lists of terse, jargon-heavy warnings — are hard to act on.")]));
body.push(bullet([b("Noise and false positives. "), t("Traditional scanners favour catching everything, which means they also flag safe code. Wading through false alarms is time-consuming and erodes trust, causing real issues to be ignored.")]));
body.push(bullet([b("Fragmentation and cost. "), t("Code analysis, website analysis, reporting, and history tracking are often separate, commercial products, placing a unified solution out of reach for smaller users.")]));
body.push(p("Cyber Shield AI addresses these problems directly: it unifies code and website scanning in one web platform, and it adds an AI layer whose explicit job is to translate raw findings into clear explanations, severity rankings, and remediation advice — turning a wall of warnings into an actionable report that a non-specialist can understand and use."));

body.push(h2("1.3 Project Objectives"));
body.push(p("The project set out to achieve the following objectives:"));
body.push(num("Build a web platform that scans source code for a representative set of security vulnerabilities, each mapped to its CWE identifier."));
body.push(num("Add dynamic scanning of live websites for common configuration and transport-security weaknesses."));
body.push(num("Design an AI layer that explains each finding in plain language, ranks it by severity, and proposes a fix — with the explicit goal of reducing false positives."));
body.push(num("Provide user accounts, persistent scan history, and an administrative view of all users and their activity."));
body.push(num("Engineer the platform defensively and legally, with authentication, SSRF protection, rate limiting, and ownership verification for active website scans."));
body.push(num("Evaluate the system quantitatively on a labelled benchmark and report standard accuracy metrics."));

body.push(h2("1.4 Scope and Limitations"));
body.push(p("The project delivers a fully working platform covering the objectives above. To keep the scope achievable within a graduation project, the following boundaries were set. The static scanner uses a curated rule set rather than attempting full data-flow (taint) analysis. The website scanner performs safe, non-intrusive checks by default; intrusive (active) probing is deliberately gated behind ownership verification and is intentionally limited. The dedicated machine-learning model is not trained within this project; instead, the platform lays the groundwork by collecting a labelled dataset and defining the evaluation methodology, so that training becomes a well-defined next step rather than an open-ended research effort."));

body.push(h2("1.5 Significance"));
body.push(p("The significance of the project is twofold. Practically, it produces a usable tool that makes security scanning approachable for non-specialists, which is a genuine and widespread need. Academically, it demonstrates a measured, honest engineering process: the system is not only built but evaluated, its weaknesses are analysed rather than hidden, and its design choices are justified against the current research and commercial landscape. The hybrid-AI approach it adopts — using an AI model as a second-stage reviewer over deterministic scanners — mirrors the direction the research community itself has identified as most promising, which positions the work as both practically useful and academically current."));

body.push(h2("1.6 Report Organisation"));
body.push(p("The remainder of this report is organised as follows. Chapter 2 reviews the related academic research and commercial tools. Chapter 3 analyses the system requirements and specifies the main use cases. Chapter 4 presents the system design, including architecture, database, and data-flow diagrams. Chapter 5 documents the implementation across the four development phases and details the detection rules. Chapter 6 details the security and legal safeguards. Chapter 7 describes the testing and the quantitative evaluation. Chapter 8 provides a complete visual walkthrough of the finished platform. Chapter 9 covers project management and methodology, and Chapter 10 concludes and outlines future work. A glossary, references, and appendices follow."));
body.push(h2("1.7 Expected Outcomes"));
body.push(p("At the outset, the project was expected to deliver three tangible outcomes. The first is a working, deployable web platform that a non-specialist can use to scan code and websites and receive understandable, actionable reports. The second is a defensible engineering artefact — a clean, modular, version-controlled codebase, built with mainstream technologies, that could be maintained and extended by others. The third is a measurable research result: a quantified assessment of the scanner's accuracy, together with a clearly defined methodology for measuring the AI layer's future contribution. All three outcomes were achieved, as the chapters that follow demonstrate."));
body.push(pageBreak());

// ============================================================ CH 2
body.push(h1("Chapter 2: Literature Review and Related Work"));
body.push(h2("2.1 Security Vulnerabilities and Classification"));
body.push(p("A security vulnerability is a weakness in a system that an attacker can exploit to violate the system's security policy. The field relies on two shared references. The Common Weakness Enumeration (CWE) catalogues weakness types with stable identifiers, enabling precise communication: rather than vaguely describing \"a database problem,\" an analyst can cite CWE-89 and everyone understands SQL Injection is meant. The OWASP Top 10 ranks the most critical web application security risks and is widely used in education and compliance. Cyber Shield AI anchors every finding to a CWE identifier, connecting its output to this global taxonomy and making its reports verifiable against authoritative sources."));
body.push(p("The vulnerabilities most relevant to this project include injection flaws (SQL injection, command injection), cross-site scripting (XSS), exposure of secrets, use of weak cryptography, insecure deserialisation, dangerous configuration such as leaving debug mode enabled in production, and transport-security weaknesses such as missing HTTPS or invalid TLS certificates. Each of these is represented by at least one detection rule in the platform, as detailed in Chapter 5."));

body.push(h2("2.2 Static Application Security Testing (SAST)"));
body.push(p("SAST tools analyse source code without executing it. They range from simple pattern matchers to sophisticated engines that track how data flows through a program (taint analysis). Several tools define the current landscape:"));
body.push(bullet([b("Semgrep "), t("is a fast, pattern-based scanner that developers can extend with custom rules and that is popular for continuous-integration pipelines; it is known for speed but does not track technical debt.")]));
body.push(bullet([b("SonarQube "), t("is primarily a code-quality platform with security scanning added; its community edition offers limited taint analysis and narrower security coverage than dedicated tools.")]));
body.push(bullet([b("Snyk Code "), t("pairs AI-driven semantic analysis with data-flow tracking and emphasises developer-friendly, fast feedback with auto-fix suggestions.")]));
body.push(bullet([b("Bandit "), t("is a focused SAST tool for Python that flags common insecure patterns — conceptually close to the rule-based engine built in this project.")]));
body.push(p("Cyber Shield AI's static engine follows the pattern-based philosophy of tools like Semgrep and Bandit: a curated catalogue of rules, each tied to a CWE, that can be extended with a single new entry. This keeps the engine transparent and auditable, which is valuable in an educational context, while leaving room to integrate a heavier external engine in future."));

body.push(h2("2.3 Dynamic Application Security Testing (DAST)"));
body.push(p("DAST tools test a running application from the outside. OWASP ZAP is the best-known open-source dynamic scanner for web applications and APIs. Dynamic testing finds problems that are invisible in source code — missing security headers, expired or invalid TLS certificates, insecure cookie flags, and server misconfiguration — because these only exist once the application is deployed and configured. A well-known limitation is that DAST can only test the paths it can reach. Cyber Shield AI's website scanner implements a focused, safe subset of dynamic checks (security headers, TLS, cookies, information disclosure) and gates any intrusive probing behind ownership verification, as described in Chapters 5 and 6."));

body.push(h2("2.4 Commercial AI-Enhanced Platforms"));
body.push(p("The commercial market has moved decisively toward combining AI with established scanning engines rather than replacing them. Invicti describes its approach as AI-enhanced DAST, applying different AI technologies to specific auxiliary tasks — for example, an LLM-based form filler that helps the scanner get past web-form validation so it can reach and test the backend — while a deterministic engine performs repeatable vulnerability testing. Invicti also highlights AI-aided correlation and deduplication that link results across SAST, SCA, DAST, and container scanners. Snyk frames AI as a way to make application-security scanning smarter and more developer-friendly, and Astra markets an AI-powered scanner that intelligently crawls and analyses web applications. Checkmarx promotes hybrid scanning that combines techniques for more complete coverage."));
body.push(p("The consistent lesson from the commercial landscape is architectural: successful products split responsibilities, using AI for auxiliary reasoning (explanation, correlation, triage, navigation) while a deterministic engine does the repeatable detection. Cyber Shield AI adopts exactly this split — deterministic scanners produce findings, and the AI layer reasons about them — which keeps detection predictable and testable while making the output genuinely helpful."));

body.push(h2("2.5 Large Language Models for Vulnerability Triage"));
body.push(p("A growing body of recent academic research studies whether Large Language Models (LLMs) can reduce the false positives that plague traditional scanners. The findings are directly relevant to this project's design:"));
body.push(bullet([b("LLMs as a filter on static-analysis output. "), t("The ZeroFalse study (2025) treats an LLM as a filter applied to SAST results, relying on CWE-specific prompting, and reports that reasoning-oriented models supported by CWE-specific prompts provide the most reliable false-positive reduction. It credits LLM4SA (Wen et al., 2024) as the first LLM-based approach to mitigating static-analysis false positives.")]));
body.push(bullet([b("Measured false-positive reduction. "), t("A 2025 study on complementary analysis of security-tool alerts found that its best model detected roughly 34% of all false positives without missing genuine weaknesses, and that combining several models raised that to around 38%; it also found that advanced prompting techniques such as Chain-of-Thought and Self-Consistency substantially improve false-positive detection.")]));
body.push(bullet([b("Agent-based filtering and its trade-offs. "), t("A 2026 comparison of LLM-based coding agents reports that such agents can remove the majority of SAST noise on the OWASP Benchmark, though the gains depend on the model chosen, and aggressive reduction trades off against cost.")]));
body.push(bullet([b("Caution from industry. "), t("An industrial study at Tencent cautions that, despite strong results on open-source benchmarks, the effectiveness of LLMs in real enterprise settings remains unclear, underlining the need for honest, measured evaluation.")]));
body.push(p("The clear consensus is that LLMs work best as a second-stage triage layer on top of deterministic scanners, not as standalone detectors, and that results vary by model and by CWE category. This consensus is the intellectual foundation of Cyber Shield AI's hybrid design and of its chosen evaluation strategy — measuring the scanner's own accuracy first, then positioning the AI filter as the next measurable improvement."));

body.push(h2("2.6 Gap Analysis"));
body.push(p("The review reveals a clear gap that this project targets. Powerful tools exist, but they are fragmented (separate products for SAST, DAST, and reporting), assume security expertise, and are typically commercial. The research frontier — using LLMs to explain and triage findings — is promising but mostly explored in isolated academic settings rather than delivered as an approachable, unified product for non-specialists. Cyber Shield AI occupies this gap: a single, accessible web platform that unifies code and website scanning, speaks the user's language through an AI layer, and is built and evaluated transparently."));
body.push(h2("2.7 Comparison Summary"));
body.push(p("The table below positions Cyber Shield AI against representative tools across the dimensions that matter most to the target user. The goal is not to claim parity with mature commercial suites, but to show where a focused, unified, explanation-first platform fits."));
body.push(makeTable(
  ["Capability", "Semgrep", "OWASP ZAP", "Snyk", "Cyber Shield AI"],
  [
    ["Static code analysis", "Yes", "No", "Yes", "Yes"],
    ["Live website analysis", "No", "Yes", "Partial", "Yes"],
    ["AI explanation of findings", "No", "No", "Partial", "Yes"],
    ["Unified in one web app", "No", "No", "Partial", "Yes"],
    ["Built-in history & trend", "No", "No", "Yes", "Yes"],
    ["Free / open to use", "Yes", "Yes", "Freemium", "Yes"],
    ["Aimed at non-specialists", "No", "No", "Partial", "Yes"],
  ],
  [2760, 1650, 1650, 1650, 1650]
));
body.push(p("The comparison clarifies the project's niche: it is the only option in this set that unifies code and website analysis, explains every finding in plain language, and tracks progress over time, in one free, approachable web application — precisely the combination the target user lacks."));

body.push(h2("2.8 Understanding the Vulnerabilities Addressed"));
body.push(p("To ground the design that follows, this section explains the mechanism and real-world impact of each class of vulnerability the platform detects. Understanding why each flaw is dangerous is essential to appreciating what the detection rules and the AI explanations are for."));
body.push(h3("Injection (SQL and Command)"));
body.push(p("Injection flaws arise when untrusted input is mixed with a command or query so that the input changes the command's structure rather than merely supplying data. In SQL injection, an attacker who controls part of a query can bypass authentication, read or modify any data in the database, or delete entire tables; it remains one of the most damaging and common web vulnerabilities. In command injection, the attacker's input reaches an operating-system shell, allowing arbitrary commands to run with the privileges of the application — often a complete takeover of the server. Both share a single root cause and a single cure: never let data cross the boundary into code. The platform detects the tell-tale concatenation patterns and recommends parameterisation and fixed argument lists."));
body.push(h3("Cross-Site Scripting (XSS)"));
body.push(p("XSS occurs when an application includes untrusted data in a web page without proper escaping, so that the victim's browser executes attacker-supplied script. Through XSS an attacker can steal session cookies, impersonate the victim, deface pages, or redirect users to malicious sites. Because the script runs in the victim's browser with the victim's privileges, XSS undermines the trust between a user and a site they believe is safe. The platform flags direct, unescaped writes into the page and recommends safe insertion and sanitisation."));
body.push(h3("Exposure of Secrets"));
body.push(p("Hardcoded passwords, API keys, and tokens are among the most frequently leaked secrets, often published inadvertently when code is pushed to a public repository. A single leaked cloud key can let an attacker run up enormous bills, access private data, or pivot deeper into an organisation's infrastructure. The platform recognises secret-like assignments and the distinctive format of cloud keys, and recommends moving all secrets to environment variables or a secrets manager."));
body.push(h3("Weak Cryptography and Insecure Deserialisation"));
body.push(p("Using broken hashing algorithms such as MD5 or SHA-1 for passwords or signatures lets attackers forge data or crack credentials, because these algorithms are no longer collision- or pre-image-resistant. Insecure deserialisation — reconstructing objects from untrusted data — can hand an attacker remote code execution, because the deserialiser can be tricked into instantiating dangerous objects. The platform flags both and recommends modern algorithms and safe data formats."));
body.push(h3("Dangerous Configuration and Transport Weaknesses"));
body.push(p("Many breaches stem not from code but from configuration: debug mode left on in production leaks stack traces and internal details and can even expose a console; disabled TLS verification silently accepts forged certificates, enabling man-in-the-middle interception. On the website side, missing security headers, expired certificates, and insecure cookies weaken the protections browsers would otherwise enforce. The platform's static rules catch the configuration flaws in code, and its website scanner catches the deployment-time weaknesses on the live site — the two halves of the same problem."));
body.push(pageBreak());

// ============================================================ CH 3
body.push(h1("Chapter 3: System Analysis"));
body.push(h2("3.1 Overview"));
body.push(p("System analysis translates the project's goals into concrete, verifiable requirements. This chapter identifies the people who use the system, the functions it must provide, the quality attributes it must satisfy, and the main use cases that tie actors to functions."));

body.push(h2("3.2 Stakeholders and Actors"));
body.push(p("The platform recognises three actors, each with a distinct level of access:"));
body.push(bullet([b("Guest "), t("— an unauthenticated visitor. A guest can view the interface and create an account, but cannot run any scan. This restriction is a deliberate security and accountability decision: every scan is tied to a known account.")]));
body.push(bullet([b("Registered User "), t("— an authenticated user who can run code scans and website scans, view their scan history, see their security-score trend over time, and export reports to PDF.")]));
body.push(bullet([b("Administrator "), t("— a privileged account that can additionally view every user and all of their scans, and block or unblock any non-administrator account. The administrator account is created automatically when the server starts.")]));
body.push(...figure("d4_usecase.jpg", "Use-case diagram showing the three actors and the functions available to each."));

body.push(h2("3.3 Functional Requirements"));
body.push(p("The functional requirements specify what the system must do."));
body.push(makeTable(
  ["ID", "Requirement"],
  [
    ["FR-1", "The system shall allow a visitor to register an account with a username and password."],
    ["FR-2", "The system shall authenticate users and issue a session token on login."],
    ["FR-3", "The system shall require authentication before any scan is performed."],
    ["FR-4", "The system shall scan pasted or uploaded source code and report findings with CWE, severity, and line number."],
    ["FR-5", "The system shall scan a live website for security-header, TLS, cookie, and information-disclosure issues."],
    ["FR-6", "The system shall generate an AI explanation, severity ranking, and remediation for each finding."],
    ["FR-7", "The system shall compute an overall security score (0–100) for each scan."],
    ["FR-8", "The system shall persist each scan and display a per-user scan history."],
    ["FR-9", "The system shall display a security-score trend chart across a user's scans."],
    ["FR-10", "The system shall allow a user to export a scan report to PDF."],
    ["FR-11", "The system shall require verified ownership before performing active website checks."],
    ["FR-12", "The system shall provide an administrator view of all users and their scans."],
    ["FR-13", "The system shall allow an administrator to block and unblock non-administrator users."],
  ],
  [1100, 8260]
));

body.push(h2("3.4 Non-Functional Requirements"));
body.push(p("Non-functional requirements specify quality attributes — how well the system performs its functions."));
body.push(makeTable(
  ["Attribute", "Requirement"],
  [
    ["Security", "Passwords hashed with PBKDF2; SSRF protection; rate limiting; login required for all scans."],
    ["Usability", "Clear, English-language interface; findings explained in plain language; one-click PDF export."],
    ["Performance", "Local scans return within seconds; response bodies capped to protect the scanner."],
    ["Reliability", "The AI layer degrades gracefully to local analysis if the external API is unavailable."],
    ["Legality", "Active website probing is restricted to sites the user has proven they own."],
    ["Maintainability", "Modular code; a new detection rule is a single entry in the rule catalogue."],
    ["Portability", "Runs from a Python virtual environment or a Docker container."],
  ],
  [2200, 7160]
));

body.push(h2("3.5 Feasibility Study"));
body.push(p("The project was feasible on all standard axes. Technically, it is built entirely on mature, free, open-source technologies (Python, FastAPI, SQLite, standard web technologies), with an optional paid AI upgrade that is not required for operation. Economically, there is no licensing cost; the only variable cost is optional AI-API usage. Operationally, the platform runs on a single machine for development and can be containerised for deployment, making it practical to demonstrate and to hand over. Scheduling was managed through the four-phase plan, each phase producing a demonstrable increment, which kept the project continuously on track."));

body.push(h2("3.6 Use-Case Specifications"));
body.push(p("The four most important use cases are specified below in detail, each describing its actor, preconditions, main flow, and the alternative flows that the system handles."));
body.push(...useCase("UC-1: Register / Login", [
  ["Actor", "Guest"],
  ["Precondition", "The visitor is not authenticated."],
  ["Main flow", "The visitor opens the Settings menu, chooses Login or Sign up, enters a username and password, and submits. The server validates the input, creates or authenticates the account, and returns a session token that the browser stores."],
  ["Alternative", "If the username is taken (registration) or the credentials are wrong (login), the server returns an error that is shown in the dialog. A blocked account is refused with a clear message."],
  ["Postcondition", "The user is authenticated and the full interface is enabled."],
]));
body.push(...useCase("UC-2: Scan Source Code", [
  ["Actor", "Registered User"],
  ["Precondition", "The user is authenticated and within the rate limit."],
  ["Main flow", "The user pastes or uploads code and presses Run scan. The server runs the static scanner, enriches the findings with the AI layer, computes a security score, saves the scan, and returns the report, which the browser renders with expandable findings."],
  ["Alternative", "An unauthenticated attempt opens the login dialog. Exceeding the rate limit returns HTTP 429."],
  ["Postcondition", "The scan is stored in the user's history and reflected in the trend chart."],
]));
body.push(...useCase("UC-3: Scan a Website", [
  ["Actor", "Registered User"],
  ["Precondition", "The user is authenticated; the target URL is public (SSRF guard) for passive checks."],
  ["Main flow", "The user enters a URL and presses Scan website. Passive checks run immediately. If active mode is selected, the server first verifies ownership; only on success does it perform active checks."],
  ["Alternative", "A private or reserved target is refused by the SSRF guard. Active mode without verified ownership returns a verification token and instructions."],
  ["Postcondition", "The website scan is stored and reported like a code scan."],
]));
body.push(...useCase("UC-4: Block a User", [
  ["Actor", "Administrator"],
  ["Precondition", "The administrator is authenticated; the target is a non-administrator."],
  ["Main flow", "From the administrator panel, the administrator clicks the block control beside a user. The server marks the user blocked, clears their session, and the panel refreshes."],
  ["Alternative", "Attempting to block oneself or another administrator is refused with HTTP 400."],
  ["Postcondition", "The blocked user is signed out and cannot log in until unblocked."],
]));

body.push(h2("3.7 Requirements Traceability"));
body.push(p("Every functional requirement is realised by a specific component and verified by a specific test, as summarised in the traceability matrix below."));
body.push(makeTable(
  ["Requirement", "Realised by", "Verified by"],
  [
    ["FR-1, FR-2, FR-3", "auth.py, main.py", "Smoke test (register/login/anon-refused)"],
    ["FR-4", "scanner.py", "Benchmark evaluation"],
    ["FR-5, FR-11", "web_scanner.py", "SSRF + ownership tests"],
    ["FR-6", "ai_analysis.py", "Manual + report inspection"],
    ["FR-7", "scanner.py / web_scanner.py", "Report inspection"],
    ["FR-8, FR-9, FR-10", "frontend + db.py", "Visual walkthrough"],
    ["FR-12, FR-13", "main.py (admin), bootstrap.py", "Block/unblock tests"],
  ],
  [2600, 3700, 3060]
));

body.push(h2("3.8 Constraints and Assumptions"));
body.push(p("Several constraints bounded the design. The platform targets a single-server deployment for this project, so the rate limiter and session store are in-memory; a multi-server deployment would move these to a shared store such as Redis. The static scanner operates on text and does not compile or execute the code under analysis, which keeps it safe and fast but limits it to syntactic patterns rather than deep semantic analysis. The website scanner assumes the target is reachable over the public internet and respects an eight-second timeout. The platform assumes that users supplying code or URLs are acting on assets they are entitled to analyse, an assumption the ownership-verification mechanism enforces for the most sensitive operations. These constraints are explicit so that the results in later chapters are read in the correct context."));
body.push(pageBreak());

// ============================================================ CH 4
body.push(h1("Chapter 4: System Design"));
body.push(h2("4.1 Architectural Overview"));
body.push(p("Cyber Shield AI follows a classic layered architecture. Separating the system into independent layers keeps responsibilities clear, makes each part testable in isolation, and allows any single layer — for example, swapping SQLite for PostgreSQL in the data layer, or enabling the Claude API in the analysis layer — to change without disturbing the others."));
body.push(...figure("d1_architecture.jpg", "The four-layer system architecture of Cyber Shield AI.", 580));
body.push(p("The four layers are:"));
body.push(bullet([b("Presentation layer "), t("— the browser-based user interface (HTML, CSS, JavaScript) that provides the code-scan and website-scan screens, authentication, settings, and the administrator panel. It communicates with the server purely over a JSON REST API.")]));
body.push(bullet([b("Application layer "), t("— the FastAPI server, which handles authentication and sessions, exposes the scan and administrative endpoints, and enforces cross-cutting concerns such as rate limiting and SSRF protection.")]));
body.push(bullet([b("Analysis engines "), t("— the static code scanner, the website scanner, and the hybrid AI layer. These produce and enrich the findings.")]));
body.push(bullet([b("Data layer "), t("— the SQLite database (accessed through the SQLAlchemy ORM) that stores users and scans, plus the appended dataset file used to accumulate training data.")]));

body.push(h2("4.2 Technology Stack and Justification"));
body.push(makeTable(
  ["Layer", "Technology", "Why"],
  [
    ["Frontend", "HTML / CSS / JavaScript", "Zero build step; runs in any browser; full control over the premium dark UI."],
    ["Backend", "Python + FastAPI", "Python is the native language of security tooling; FastAPI is modern, fast, and self-documenting."],
    ["Database", "SQLite + SQLAlchemy", "Zero-configuration for development; the ORM makes a later move to PostgreSQL a one-line change."],
    ["AI", "Claude API (optional)", "A capable reasoning model for explanation and triage; the system runs without it."],
    ["Auth", "PBKDF2 (hashlib)", "A standard, salted, iterated password hash available in the Python standard library."],
    ["Deployment", "Docker", "Reproducible, isolated deployment as a non-root container."],
  ],
  [1500, 2600, 5260]
));

body.push(h2("4.3 Database Design"));
body.push(p("The data model is intentionally compact: two tables capture everything the platform needs. The USERS table stores accounts, including the hashed password, the current session token, and the administrative and blocked flags. The SCANS table stores one row per scan, including summary counts for fast display and the complete result as a JSON document for later review and for accumulating training data. A one-to-many relationship links a user to their scans."));
body.push(...figure("d2_erd.jpg", "Entity–relationship diagram: one user owns many scans.", 560));
body.push(p("Storing the full result as JSON in the SCANS table is a deliberate choice. It lets the platform re-display any historical scan in full detail without a complex relational schema for findings, and it means the accumulated scan history doubles as a structured dataset for future model training."));

body.push(h2("4.4 Data Flow"));
body.push(p("Every scan — whether of code or of a website — follows the same six-stage pipeline. Centralising this flow means the authentication, rate-limiting, AI-enrichment, persistence, and reporting logic are written once and reused for both scan types."));
body.push(...figure("d3_dataflow.jpg", "The six-stage scan pipeline, from submission to report.", 540));
body.push(p("The pipeline begins when an authenticated user submits code or a URL. The request passes authentication and rate-limit checks (and, for URLs, the SSRF guard). The relevant engine then produces raw findings, which the AI layer explains and ranks. The enriched result is persisted to the database and appended to the training dataset, and finally the report is rendered for the user, who can expand each finding, view the trend, export a PDF, or revisit the scan from their history."));

body.push(h2("4.5 API Design"));
body.push(p("The server exposes a small, consistent REST API. Authentication is carried by a bearer token in the Authorization header. The main endpoints are summarised below; a fuller reference with example payloads appears in Appendix C."));
body.push(makeTable(
  ["Method & Path", "Purpose", "Access"],
  [
    ["POST /api/register", "Create an account", "Public"],
    ["POST /api/login", "Authenticate, return a token", "Public"],
    ["GET /api/me", "Current user profile", "Public"],
    ["POST /api/scan", "Scan source code", "User"],
    ["POST /api/web-scan", "Scan a live website", "User"],
    ["GET /api/history", "List the user's past scans", "User"],
    ["GET /api/scan/{id}", "Retrieve one past scan", "User"],
    ["GET /api/ai-status", "Current AI mode", "Public"],
    ["GET /api/admin/overview", "All users and their scans", "Admin"],
    ["POST /api/admin/block", "Block or unblock a user", "Admin"],
  ],
  [2900, 4160, 2300]
));

body.push(h2("4.6 User-Interface Design"));
body.push(p("The interface adopts a premium dark theme with cyan and violet accents, chosen to convey a modern security-technology aesthetic and to keep long lists of findings easy to scan. The design is consistent across every screen: a persistent top bar carries the brand, the live AI-mode indicator, the server-status chip, and the Settings menu; the main workspace is organised with clear tabbed panels; and severity is always communicated with the same colour language (red for critical, orange for high, amber for medium, blue for low). Chapter 8 presents the finished interface in full."));

body.push(h2("4.7 Security Architecture"));
body.push(p("Security is not a single feature but a property of the whole design. The architecture builds in defence at several layers: authentication gates every scan; the SSRF guard sits in front of all outbound requests; the rate limiter protects against abuse; and ownership verification governs intrusive website checks. These mechanisms are detailed in Chapter 6."));

body.push(h2("4.8 Sequence of a Scan"));
body.push(p("Reading the architecture together with the data flow, the sequence of a single code scan can be traced through the components in order. The browser sends a POST request to the scan endpoint carrying the code and the user's bearer token. FastAPI first resolves the authentication dependency, which looks up the token and rejects the request if it is absent, invalid, or belongs to a blocked user. The rate-limit dependency then records the request and rejects it if the user's window is full. Control passes to the scanner module, which runs its rules over the code and returns a structured list of findings with a computed score. The AI-analysis module enriches each finding and writes the summary, appending every finding to the dataset. The main handler persists the result through the ORM and returns the enriched JSON, which the browser renders into the interactive report. This single, well-defined sequence — shared by both scan types — is what makes the system easy to reason about and to test."));
body.push(pageBreak());

// ============================================================ CH 5
body.push(h1("Chapter 5: Implementation"));
body.push(h2("5.1 Development Approach and Environment"));
body.push(p("The platform was built incrementally in four phases, each delivering a working, demonstrable increment before the next began. This phased approach reduced risk, kept the system runnable at every step, and made progress easy to review. The backend is Python 3.11 with FastAPI, served by the Uvicorn ASGI server; the frontend is served as static files by the same server; and the whole project lives in a Git repository published on GitHub. The code is organised into focused modules within a backend package, a frontend directory for the interface, and an evaluation directory for the research benchmark (see Appendix B)."));

body.push(h2("5.2 Phase 1 — The Static Code Scanner (MVP)"));
body.push(p("The first phase delivered the minimum viable product: a web page where a user pastes code and receives a report. Its heart is the static scanner, a rule-based engine. Each rule combines a regular-expression pattern with educational metadata — a title, a severity, a CWE identifier, a description, and a remediation. The engine reads the submitted code line by line, applies every applicable rule, sorts the resulting findings by severity, and computes an overall security score by subtracting a severity-weighted penalty from 100."));
body.push(p("A simplified view of a single rule illustrates the design:"));
body.push(...code([
  'Rule(',
  '  id="SQLI-002",',
  '  title="User input concatenated into SQL query",',
  '  severity="critical",',
  '  cwe="CWE-89",',
  '  pattern=r"...SELECT|INSERT|UPDATE|DELETE ... + ...",',
  '  description="A SQL query is assembled by concatenating',
  '               text with variables instead of parameters.",',
  '  remediation="Use parameterised queries (placeholders)",',
  ')',
]));
body.push(p("Adding a new detection capability is therefore a single, self-contained entry in the rule catalogue — a design that keeps the engine transparent and easy to extend, echoing the philosophy of tools such as Bandit and Semgrep. The scoring function weights a critical finding at 25 points, high at 12, medium at 5, and low at 2, so the single score communicates both the number and the seriousness of the problems found."));

body.push(h2("5.3 Phase 2 — Database, Accounts, and History"));
body.push(p("The second phase added persistence and identity. Using SQLAlchemy, two tables were defined (USERS and SCANS). A lightweight authentication module was implemented: passwords are hashed with PBKDF2-HMAC-SHA256 using a random per-password salt, and a random session token is issued on login and sent as a bearer token thereafter. Every successful scan by a logged-in user is saved, and a per-user history was added to the interface, alongside the ability to open any past scan and re-view its full report."));
body.push(p("Password handling never stores or compares plaintext. The hashing and verification routines are summarised below:"));
body.push(...code([
  'def hash_password(password):',
  '    salt = secrets.token_bytes(16)',
  '    dk = pbkdf2_hmac("sha256", password, salt, 200_000)',
  '    return f"pbkdf2$200000${salt.hex()}${dk.hex()}"',
  '',
  '# verify_password re-derives the hash and compares in',
  '# constant time with secrets.compare_digest(...)',
]));

body.push(h2("5.4 Phase 3 — The Hybrid AI Layer, Trend, and PDF"));
body.push(p("The third phase introduced the project's defining feature: the hybrid AI layer. This layer takes the raw findings from a scanner and enriches each one with a plain-language explanation, a confidence estimate, and a prioritised ordering, and writes an executive summary for the whole scan. It operates in two modes, chosen automatically. By default it runs a built-in local analysis that requires no API key and no network access. When an ANTHROPIC_API_KEY is present in the environment, it transparently switches to calling the Claude API for deeper analysis. A live indicator in the interface shows which mode is active."));
body.push(p("Crucially, in both modes every finding and its explanation are appended to a dataset file. This continuously accumulating, labelled dataset is the seed from which a dedicated model could later be trained — the research contribution of the project. The same phase added a security-score trend chart, drawn as an inline SVG from the user's scan history, and one-click PDF export of any report. The user interface was also fully internationalised to English and the platform was branded as Cyber Shield AI."));

body.push(h2("5.5 Phase 4 — Website Scanning and Hardening"));
body.push(p("The fourth phase extended the platform from analysing code to analysing live websites, and hardened the whole system. The website scanner performs two tiers of checks. Passive checks are safe and legal on any site because they only read what any ordinary browser reads when visiting a page: the security headers (HSTS, Content-Security-Policy, X-Frame-Options, and others), the validity and expiry of the TLS certificate, the security flags on cookies (Secure, HttpOnly, SameSite), and version information disclosed in response headers. Active checks, which probe for sensitive exposed files, are gated behind ownership verification and are only performed on sites the user has proven they control."));
body.push(p("The same phase added three defensive controls that are described in detail in Chapter 6: SSRF protection, a response-size cap, and rate limiting. A Dockerfile was also written so the platform can run as an isolated, non-root container."));

body.push(h2("5.6 The Administrative Module"));
body.push(p("An administrative capability was added so that a privileged account can oversee the platform. The administrator account is created automatically when the server starts, with credentials that can be overridden through environment variables. The administrator panel lists every user with their scan count and join date, refreshes automatically so that newly registered users and their activity appear without a re-login, and provides a one-click control to block or unblock any non-administrator account. A blocked user is immediately signed out and cannot log in again until unblocked, and the system prevents an administrator from blocking themselves or another administrator. Database schema changes introduced across phases (the administrative and blocked flags) are applied by a small bootstrap routine that runs on start-up, so an existing database upgrades automatically without losing data."));

body.push(h2("5.7 The Detection Rule Catalogue"));
body.push(p("The static scanner ships with eleven rules spanning the most important weakness classes. Each is mapped to a CWE identifier and assigned a severity:"));
body.push(makeTable(
  ["Rule", "Vulnerability", "Severity", "CWE"],
  [
    ["SQLI-001/002", "SQL Injection", "Critical", "CWE-89"],
    ["CMDI-001", "OS Command Injection", "Critical", "CWE-78"],
    ["EVAL-001", "Dangerous eval / exec", "High", "CWE-95"],
    ["XSS-001", "Cross-Site Scripting", "High", "CWE-79"],
    ["SECRET-001", "Hardcoded secret / password", "High", "CWE-798"],
    ["SECRET-002", "Exposed AWS access key", "Critical", "CWE-798"],
    ["CRYPTO-001", "Weak hashing (MD5/SHA1)", "Medium", "CWE-327"],
    ["DESER-001", "Insecure deserialisation", "High", "CWE-502"],
    ["CONF-001", "Debug mode enabled", "Medium", "CWE-489"],
    ["CONF-002", "TLS verification disabled", "High", "CWE-295"],
    ["RAND-001", "Insecure randomness", "Low", "CWE-338"],
  ],
  [2100, 3700, 1700, 1860]
));

body.push(h2("5.8 Detection Rules in Detail"));
body.push(p("Each rule is explained below with a representative vulnerable pattern and its fix, so the reasoning behind every detection is transparent."));

body.push(h3("5.8.1 SQL Injection (CWE-89)"));
body.push(p("SQL injection occurs when untrusted input is concatenated directly into a database query, letting an attacker alter the query's meaning — reading, modifying, or deleting data they should not. The scanner flags string-built queries and f-string queries."));
body.push(...code(['query = "SELECT * FROM users WHERE name = \'" + name + "\'"   # vulnerable',
  'cur.execute("SELECT * FROM users WHERE id = %s", (uid,))      # safe (parameterised)']));

body.push(h3("5.8.2 OS Command Injection (CWE-78)"));
body.push(p("Command injection arises when user input reaches a shell command, allowing arbitrary commands to run on the server. The scanner flags calls that execute shell commands with concatenated input."));
body.push(...code(['os.system("ping -c 1 " + host)                 # vulnerable',
  'subprocess.run(["ping","-c","1",host], shell=False)  # safer']));

body.push(h3("5.8.3 Dangerous eval / exec (CWE-95)"));
body.push(p("Passing untrusted input to eval or exec allows an attacker to execute arbitrary code. The scanner flags any use of these functions, recommending safe parsers such as json.loads instead."));

body.push(h3("5.8.4 Cross-Site Scripting (CWE-79)"));
body.push(p("XSS occurs when user-controlled content is written into a page without escaping, allowing a malicious script to run in a victim's browser. The scanner flags direct writes through innerHTML or document.write and recommends textContent or a sanitiser such as DOMPurify."));

body.push(h3("5.8.5 Hardcoded Secrets and Exposed Keys (CWE-798)"));
body.push(p("Secrets written directly into source code leak whenever the code is shared or published. The scanner flags assignments of password, token, or API-key values to string literals, and specifically detects the recognisable format of an AWS access key. The fix is to load secrets from environment variables or a secrets manager."));

body.push(h3("5.8.6 Weak Cryptography (CWE-327)"));
body.push(p("MD5 and SHA-1 are broken for security purposes. The scanner flags their use and recommends SHA-256 or stronger, and for passwords a purpose-built algorithm such as bcrypt, Argon2, or PBKDF2."));

body.push(h3("5.8.7 Insecure Deserialisation (CWE-502)"));
body.push(p("Deserialising untrusted data with tools such as Python's pickle can lead to remote code execution. The scanner flags pickle.loads and unsafe YAML loading, recommending safe alternatives such as JSON or yaml.safe_load."));

body.push(h3("5.8.8 Dangerous Configuration (CWE-489, CWE-295)"));
body.push(p("Leaving debug mode enabled in production exposes sensitive internals and, in some frameworks, allows code execution; disabling TLS certificate verification opens the door to man-in-the-middle attacks. The scanner flags both and recommends environment-controlled configuration and always-on certificate verification."));

body.push(h3("5.8.9 Insecure Randomness (CWE-338)"));
body.push(p("Ordinary random-number generators are predictable and unsuitable for security tokens. The scanner flags their use for such purposes and recommends cryptographically secure generators (Python's secrets, Node's crypto)."));

body.push(h2("5.9 Website Checks in Detail"));
body.push(p("The website scanner's passive checks, all of which are safe on any site, are summarised below."));
body.push(makeTable(
  ["Check", "What it verifies", "CWE"],
  [
    ["HTTPS / TLS", "The site is served over HTTPS with a valid, unexpired certificate.", "CWE-319/295"],
    ["HSTS header", "Strict-Transport-Security is set to enforce HTTPS.", "CWE-319"],
    ["Content-Security-Policy", "A CSP header limits sources and mitigates XSS.", "CWE-1021"],
    ["X-Frame-Options", "Clickjacking protection is present.", "CWE-1021"],
    ["X-Content-Type-Options", "MIME-sniffing is disabled (nosniff).", "CWE-693"],
    ["Cookie flags", "Cookies set Secure, HttpOnly, and SameSite.", "CWE-614"],
    ["Information disclosure", "Server / X-Powered-By headers do not leak versions.", "CWE-200"],
  ],
  [2500, 5100, 1760]
));

body.push(h2("5.10 The Hybrid AI Layer in Detail"));
body.push(p("The AI layer is the module that distinguishes Cyber Shield AI from a plain scanner. Its public interface is a single function, analyze, that receives the raw scan result and returns the same structure enriched with an executive summary and, on every finding, a plain-language explanation and a confidence value. The mode is selected automatically: if an API key and the client library are both present, the layer calls the Claude API; otherwise it uses a deterministic local analysis. Either way, every finding is appended to the training dataset."));
body.push(...code([
  'def analyze(scan):',
  '    mode = "claude" if (API_KEY and library) else "mock"',
  '    if mode == "claude":',
  '        try:    return _claude_analyze(scan)   # real AI',
  '        except: mode = "mock"                  # graceful fallback',
  '    # local analysis: explain each finding from its metadata',
  '    for f in scan["findings"]:',
  '        f["ai_explanation"] = _explain(f)',
  '        _record_dataset(f)      # seed the training dataset',
  '    return scan',
]));
body.push(p("When the Claude API is used, the layer sends the findings together with a prompt that instructs the model to act as a security expert, explain each finding simply, and estimate a confidence level specifically to reduce false positives — mirroring the CWE-aware, triage-oriented prompting that the research in Chapter 2 found most effective. The graceful-fallback design means a temporary API outage never breaks a scan: the platform silently degrades to local analysis and reports the mode it used."));

body.push(h2("5.11 The Scoring Algorithm and Frontend"));
body.push(p("Each scan is reduced to a single security score between 0 and 100 so that a non-specialist can grasp the result instantly. The score starts at 100 and subtracts a penalty weighted by severity — 25 for each critical finding, 12 for high, 5 for medium, and 2 for low — floored at zero. The score therefore reflects both how many problems exist and how serious they are, and it is the value plotted on the trend chart that lets users watch their security posture improve over time."));
body.push(p("The frontend is deliberately framework-free: plain HTML, CSS, and JavaScript, served as static files by the same server. This keeps the project simple to run and gives full control over the premium dark theme. The trend chart is drawn as an inline SVG computed in the browser from the user's history, and PDF export is achieved through a print-optimised stylesheet, avoiding any heavy client-side dependency."));
body.push(pageBreak());

// ============================================================ CH 6
body.push(h1("Chapter 6: Security and Legal Considerations"));
body.push(p("A security tool must itself be secure and must be used lawfully. Because Cyber Shield AI performs scans and makes outbound requests on behalf of its users, careless design could turn it into a liability or even a weapon. This chapter documents the safeguards that were therefore engineered into the platform."));

body.push(h2("6.1 Authentication and Access Control"));
body.push(p("Every scan requires a logged-in account; guests cannot scan. This provides accountability — every action is tied to a known user — and is the foundation for rate limiting and administrative oversight. Passwords are never stored in plaintext; they are hashed with PBKDF2-HMAC-SHA256 using 200,000 iterations and a random salt, and verification uses a constant-time comparison to resist timing attacks. Administrative endpoints are protected by a dedicated check that rejects non-administrators."));

body.push(h2("6.2 SSRF Protection"));
body.push(p("Server-Side Request Forgery (SSRF) is the central risk of any tool that fetches a user-supplied URL. Without protection, a user could point the scanner at internal infrastructure — private networks or a cloud provider's metadata endpoint — and use the server as a proxy to reach systems they should not. Cyber Shield AI defends against this by resolving the target hostname and rejecting the scan if any resolved address is private, reserved, link-local, or loopback (the loopback exception is configurable and intended only for local development). The metadata address used in real cloud attacks is explicitly blocked."));
body.push(...code([
  'def _ip_allowed(ip):',
  '    if ip.is_loopback:   return ALLOW_LOCALHOST',
  '    if (ip.is_private or ip.is_link_local or',
  '        ip.is_reserved or ip.is_multicast):',
  '        return False      # blocks 10.x, 192.168.x,',
  '    return True           # 169.254.169.254, etc.',
]));

body.push(h2("6.3 Rate Limiting and Resource Caps"));
body.push(p("To prevent the platform from being abused as an attack tool — for example to hammer a target with scans — a rate limiter restricts each user (or anonymous IP) to a fixed number of scan requests within a time window (twenty requests per sixty seconds). When the limit is exceeded the server responds with HTTP 429. In addition, the website scanner caps the size of any response body it downloads (to two megabytes) so that a malicious or misconfigured target cannot exhaust the scanner's resources."));

body.push(h2("6.4 Ownership Verification for Active Scans"));
body.push(p("The most legally sensitive capability is active website scanning, which probes a site more intrusively. Performing such probes against a site one does not own can be unlawful. Cyber Shield AI therefore gates all active checks behind ownership verification: the platform issues a unique token that the user must publish on the target — either as a file at a well-known path or as a meta tag on the homepage — before any active check runs. Local addresses are trusted automatically for development. This design keeps the platform firmly on the defensive side: its purpose is to help owners secure their own sites, not to attack others."));
body.push(...figure("09_ownership_verify.jpg", "Active scanning is refused until the user proves ownership of the target site.", 560));

body.push(h2("6.5 Isolation and Deployment"));
body.push(p("A Dockerfile packages the application so it can run as an isolated container under a dedicated non-root user. Containerisation limits the blast radius of any flaw in the scanner and makes deployment reproducible. The documented roadmap includes running each individual scan in its own ephemeral container for even stronger isolation."));

body.push(h2("6.6 Legal and Ethical Framing"));
body.push(p("The platform is designed as a defensive tool. It reports vulnerabilities and recommends fixes; it does not provide exploitation instructions, and it does not launch attacks against arbitrary targets. Passive website checks are equivalent to a normal browser visit and are lawful on any site; anything more intrusive is restricted to verified-owned sites. This clear ethical boundary is a deliberate and defensible design decision, appropriate for an academic project and for any eventual public deployment."));

body.push(h2("6.7 Privacy and Secrets Management"));
body.push(p("Sensitive configuration — most importantly any AI-API key and the administrator credentials — is supplied through environment variables and an un-committed .env file, never hard-coded into the repository. The database and the accumulated dataset are excluded from version control. These practices keep secrets out of the public source code while allowing the platform to be configured per deployment."));

body.push(h2("6.8 Threat Model"));
body.push(p("A threat model names the attacks a system might face and the control that answers each one. Because Cyber Shield AI is itself a security tool that acts on user input and makes outbound requests, modelling the threats against it is essential. The principal threats and their mitigations are summarised below."));
body.push(makeTable(
  ["Threat", "Impact if unmitigated", "Control in the platform"],
  [
    ["Abuse as an attack proxy (SSRF)", "Reach internal networks or cloud metadata", "Hostname resolution + private/reserved IP rejection"],
    ["Mass scanning / flooding", "Platform used to attack third parties", "Per-user and per-IP rate limiting (20/60s)"],
    ["Unauthorised scanning of others' sites", "Legal exposure", "Login required; ownership verification for active scans"],
    ["Credential theft", "Account takeover", "PBKDF2-hashed passwords; constant-time comparison"],
    ["Resource exhaustion", "Denial of service on the scanner", "8-second timeout; 2 MB response cap"],
    ["Privilege escalation", "Non-admin gains admin powers", "Dedicated admin check; admins cannot be blocked"],
    ["Secret leakage", "Keys exposed in public repo", "Environment variables; git-ignored secrets"],
  ],
  [2700, 3000, 3660]
));
body.push(p("Modelling threats explicitly, rather than adding security features ad hoc, ensures that each control answers a named risk and that no major category of attack against the platform is left unconsidered."));
body.push(pageBreak());

// ============================================================ CH 7
body.push(h1("Chapter 7: Testing and Evaluation"));
body.push(h2("7.1 Testing Strategy"));
body.push(p("The platform was validated at two levels. Functional testing confirmed that every feature behaves correctly and that the security controls actually enforce their rules. Quantitative evaluation measured how accurately the static scanner detects vulnerabilities, using a purpose-built labelled benchmark and standard information-retrieval metrics. Measuring accuracy — rather than merely demonstrating that the software runs — is what distinguishes an engineering project with a research contribution from a plain application."));

body.push(h2("7.2 Functional Testing"));
body.push(p("An automated end-to-end test exercises the complete API, and the security controls were tested explicitly. The main test cases and their outcomes are listed below."));
body.push(makeTable(
  ["Test case", "Expected", "Result"],
  [
    ["Register a new user", "200 + token", "Pass"],
    ["Anonymous scan refused", "401 Unauthorised", "Pass"],
    ["Authenticated scan saved", "200 + saved=true", "Pass"],
    ["Retrieve scan history", "200 + list", "Pass"],
    ["Wrong credentials", "401 Unauthorised", "Pass"],
    ["SSRF to private/metadata IP", "Blocked (error / 400)", "Pass"],
    ["25 rapid scans", "20× 200, 5× 429", "Pass"],
    ["Blocked user logs in", "403 Forbidden", "Pass"],
    ["Admin blocks self", "400 Bad Request", "Pass"],
    ["Unblock restores login", "200 on relogin", "Pass"],
  ],
  [3800, 3200, 2360]
));
body.push(p("All functional and security test cases pass, confirming that the features behave correctly and that the safeguards are genuinely enforced rather than merely present in the interface."));

body.push(h2("7.3 The Labelled Benchmark"));
body.push(p("To measure detection accuracy, a labelled dataset of twenty-four code samples was constructed: twelve vulnerable samples, each containing a known weakness mapped to an expected CWE, and twelve safe samples. The safe set deliberately includes \"hard negatives\" — safe code that naive scanners tend to over-flag, such as a parameterised query using a %s placeholder and a safe use of subprocess with an argument list — specifically to stress-test precision. This balanced design makes it possible to measure both missed vulnerabilities (false negatives) and false alarms (false positives)."));

body.push(h2("7.4 Metrics and Results"));
body.push(p("Each sample was classified as vulnerable or safe by the scanner, and the results were tallied into a confusion matrix of true positives (TP), false negatives (FN), true negatives (TN), and false positives (FP). From these, the standard metrics were computed: precision (how trustworthy a \"vulnerable\" verdict is), recall (how many real vulnerabilities are caught), the F1-score (their harmonic mean), and accuracy. The results are shown below."));
body.push(...figure("d5_eval.jpg", "Evaluation results: metric bar chart and confusion matrix on the 24-sample benchmark.", 580));
body.push(makeTable(
  ["Metric", "Value", "Interpretation"],
  [
    ["Precision", "85.7%", "Of all findings flagged as vulnerable, 85.7% were genuinely vulnerable."],
    ["Recall", "100%", "Every one of the twelve real vulnerabilities was detected."],
    ["F1-score", "92.3%", "The balanced harmonic mean of precision and recall."],
    ["Accuracy", "91.7%", "22 of 24 samples were classified correctly."],
  ],
  [1700, 1400, 6260]
));

body.push(h2("7.5 Error Analysis"));
body.push(p("The scanner achieved perfect recall — it missed no planted vulnerability — at the cost of two false positives, both on the deliberately chosen hard negatives: a parameterised query whose %s placeholder resembles a format operation, and a safe subprocess call that the command-execution rule flags regardless of argument safety. This profile — favouring recall over precision — is a reasonable and common default for a security scanner, because missing a real vulnerability is usually worse than raising a false alarm. Critically, it also pinpoints exactly where value can be added: the two false positives are precisely the kind of finding the AI layer is designed to filter."));

body.push(h2("7.6 Positioning Against the Research"));
body.push(p("These results connect directly to the literature reviewed in Chapter 2. The project deliberately measured the deterministic scanner's accuracy first and identified false-positive reduction as the next measurable experiment — exactly the role the research community assigns to LLM-based triage. The accumulated dataset and the defined metric suite make that next experiment — comparing precision with the Claude-API filter enabled against the raw scanner — a well-scoped and reproducible piece of future work rather than a vague aspiration."));

body.push(h2("7.7 Threats to Validity"));
body.push(p("The evaluation is honest about its limits. The benchmark is modest in size and was authored for this project; a larger, independent benchmark such as the OWASP Benchmark would strengthen the external validity of the numbers. The metrics measure the deterministic scanner only; the AI layer's contribution to precision has been architected and seeded but not yet measured. These limitations are stated plainly and are reflected in the future-work plan rather than hidden."));

body.push(h2("7.8 Performance Observations"));
body.push(p("Although performance was not a primary research objective, the platform's responsiveness was observed throughout development. A code scan of a typical file completes in well under a second in local mode, because the static engine is a single pass of pattern matching over the source lines. A passive website scan is bounded chiefly by network latency to the target and by the eight-second request timeout; the two-megabyte response cap ensures a single scan cannot consume excessive memory. When the Claude API is enabled, the end-to-end time is dominated by the model call, which is the expected trade-off for deeper analysis. These characteristics are comfortably within the expectations for an interactive web tool and leave ample headroom for the asynchronous processing that a large-scale deployment would add."));

body.push(h2("7.9 Lessons Learned"));
body.push(p("Building and evaluating the platform surfaced several lessons that shaped the final design. First, the value of a security tool for non-specialists lies less in detecting more and more in explaining clearly; the AI layer, not the raw rule count, is what turns the output into something a developer will act on. Second, honest evaluation is more persuasive than impressive-sounding claims: deliberately including hard negatives that the scanner fails on produced a precision figure below 100%, but it also produced a credible, defensible result and a clear direction for improvement. Third, security must be designed in from the start — the SSRF guard, rate limiting, and ownership verification were far easier to build as first-class parts of the request pipeline than they would have been to retrofit. Finally, the phased, always-runnable approach repeatedly proved its worth: at no point was the project a large, untested mass of code, and every milestone could be demonstrated."));
body.push(pageBreak());

// ============================================================ CH 8
body.push(h1("Chapter 8: System Walkthrough and Results"));
body.push(p("This chapter presents the finished platform screen by screen, demonstrating that every requirement from Chapter 3 is realised in a working, polished interface."));

body.push(h2("8.1 Landing and Access Control"));
body.push(p("On arrival, the platform presents a clean, dark interface with the two scan modes — Code Scan and Website Scan — as tabs. A visitor who is not signed in sees a clear notice that sign-in is required to use the scanner, enforcing the access-control requirement from the very first screen."));
body.push(...figure("01_landing.jpg", "The landing screen. Scanning is disabled until the visitor signs in."));
body.push(p("Account actions are consolidated into a single Settings menu in the top bar. For a signed-out visitor, it offers Login and Sign up; both open the authentication dialog on the appropriate tab."));
body.push(...figure("02_settings_loggedout.jpg", "The Settings menu for a signed-out visitor.", 540));
body.push(...figure("03_login_modal.jpg", "The combined sign-in and registration dialog.", 520));

body.push(h2("8.2 Scanning Source Code"));
body.push(p("Once signed in, the user can paste code directly or upload a code file from their device. A built-in vulnerable sample lets anyone try the scanner immediately. The confirmation beneath the button shows that the scan has been saved to the user's history."));
body.push(...figure("04_code_editor_sample.jpg", "The code-scan workspace with the vulnerable sample loaded."));
body.push(p("Running the scan produces a structured report. A prominent security score (0–100) summarises the result at a glance, followed by a breakdown of findings by severity, an AI-written executive summary, and the list of detected vulnerabilities — each labelled with its severity, CWE, and line number."));
body.push(...figure("05_scan_results.jpg", "A completed code-scan report: score, severity breakdown, AI summary, and findings."));
body.push(p("Expanding a finding reveals the full detail the platform is built to deliver: the exact offending code, a plain-language AI explanation of why it is dangerous, a concrete remediation, and a confidence indicator. This is where the platform fulfils its core promise of turning a terse warning into an actionable, understandable item."));
body.push(...figure("06_finding_expanded.jpg", "An expanded finding: detected code, AI explanation, how-to-fix, and confidence."));

body.push(h2("8.3 Scanning a Website"));
body.push(p("The Website Scan tab accepts a URL and offers an optional active-scan mode. The interface is explicit about the legal boundary: passive checks are safe on any site, while active checks require verified ownership."));
body.push(...figure("07_website_scan_tab.jpg", "The website-scan screen with the styled URL field and active-scan option."));
body.push(p("A passive website scan returns the same style of structured report as a code scan — a security score, a severity breakdown, an AI summary, and expandable findings — but the findings now concern transport security, headers, and cookies rather than source code."));
body.push(...figure("08_website_results.jpg", "A website-scan report, here flagging an invalid TLS certificate and missing headers."));

body.push(h2("8.4 Progress Tracking: Trend and History"));
body.push(p("Because every scan is saved, the platform can show a user how their security posture changes over time. A trend chart plots the security score across scans, and a history list gives one-click access to any past report, each annotated with its score and severity badges."));
body.push(...figure("10_trend_history.jpg", "The security-score trend chart and the scan-history list."));

body.push(h2("8.5 Administration"));
body.push(p("An administrator signing in gains an additional panel listing every user with their scan count and join date. The panel auto-refreshes, so newly registered users appear without a re-login, and a red control beside each user blocks or unblocks that account."));
body.push(...figure("11_admin_panel.jpg", "The administrator panel: all users, scan counts, and per-user block controls."));
body.push(p("For the administrator, the Settings menu additionally exposes the number of blocked users and a dedicated Blocked-users dialog, from which any account can be restored with a single click."));
body.push(...figure("12_admin_settings_menu.jpg", "The administrator's Settings menu.", 540));
body.push(...figure("13_blocked_modal.jpg", "The Blocked-users dialog, with one-click unblock.", 540));

body.push(h2("8.6 Requirements Demonstrated"));
body.push(p("The walkthrough above is not merely a tour; each screen demonstrates a specific functional requirement from Chapter 3, as mapped below, closing the loop between what was specified and what was delivered."));
body.push(makeTable(
  ["Requirement", "Demonstrated by"],
  [
    ["FR-1, FR-2 (register / login)", "Figures 9–10 (Settings menu, login dialog)"],
    ["FR-3 (login required)", "Figure 8 (sign-in notice on the landing screen)"],
    ["FR-4, FR-6, FR-7 (code scan, AI, score)", "Figures 11–13 (report, summary, expanded finding)"],
    ["FR-5, FR-11 (website scan, ownership)", "Figures 14–15 and Figure 5 (verification)"],
    ["FR-8, FR-9 (history, trend)", "Figure 16 (trend and history)"],
    ["FR-12, FR-13 (admin, blocking)", "Figures 17–19 (admin panel, menu, blocked dialog)"],
  ],
  [3800, 5560]
));

body.push(h2("8.7 Interface Consistency and Experience"));
body.push(p("A deliberate goal of the interface was consistency: the same visual language is used everywhere, so that once a user understands one screen they understand them all. Severity is always shown in the same four colours; the security score always appears as a large numeral out of one hundred; findings always expand to the same four-part detail (code, explanation, fix, confidence); and the top bar, with its live status indicators and Settings menu, is present on every view. Live indicators — the server-status chip and the AI-mode chip — keep the user informed of the system's state without requiring any action. This consistency lowers the learning curve, which matters because the platform is aimed at users who are not security specialists and may be anxious about the subject. The result, shown across the figures in this chapter, is an interface that feels like a single coherent product rather than a collection of separate tools."));
body.push(pageBreak());

// ============================================================ CH 9 (PM)
body.push(h1("Chapter 9: Project Management and Methodology"));
body.push(h2("9.1 Development Methodology"));
body.push(p("The project followed an incremental, iteration-based methodology inspired by agile practice. Rather than attempting to design and build the entire system at once, the work was divided into four phases, each of which produced a complete, demonstrable, and testable increment of the platform before the next phase began. This approach had three concrete benefits: the system was never in a broken state for long, progress could be reviewed and corrected at the end of every phase, and risk was front-loaded — the hardest and most uncertain parts (the AI layer and the website scanner) were tackled only once a solid foundation existed."));
body.push(h2("9.2 Development Timeline"));
body.push(p("The phases and their principal deliverables are summarised below."));
body.push(makeTable(
  ["Phase", "Focus", "Key deliverables"],
  [
    ["Phase 1", "MVP", "Web interface; static code scanner with 11 CWE rules; security score."],
    ["Phase 2", "Persistence", "SQLite database; accounts; PBKDF2 authentication; scan history."],
    ["Phase 3", "Intelligence", "Hybrid AI layer; score trend chart; PDF export; English UI; branding."],
    ["Phase 4", "Dynamic & hardening", "Website scanner; SSRF guard; rate limiting; Docker; admin module."],
    ["Evaluation", "Research", "Labelled benchmark; metrics harness; results and error analysis."],
  ],
  [1500, 2400, 5460]
));
body.push(h2("9.3 Version Control and Collaboration"));
body.push(p("The entire project is tracked in a Git repository and published on GitHub. Each phase and significant change was recorded as a descriptive commit, producing a transparent history of how the platform evolved from a single scanning page into the complete system documented here. Version control also underpins reproducibility: the exact state of the code that produced the evaluation results is permanently recorded."));
body.push(h2("9.4 Risk Management"));
body.push(p("The principal risks were identified early and mitigated by design, as summarised below."));
body.push(makeTable(
  ["Risk", "Mitigation"],
  [
    ["AI dependency / API outage", "Hybrid design with automatic local fallback; the system runs with no API key."],
    ["Legal exposure of website scanning", "Passive-by-default; active checks gated behind ownership verification."],
    ["Platform abused as an attack tool", "Login required; SSRF guard; rate limiting; response-size cap."],
    ["Scope creep", "Fixed four-phase plan with demonstrable increments."],
    ["Secret leakage in a public repo", "Secrets via environment variables; database and keys git-ignored."],
  ],
  [3400, 5960]
));
body.push(pageBreak());

// ============================================================ CH 10 (Conclusion)
body.push(h1("Chapter 10: Conclusion and Future Work"));
body.push(h2("10.1 Summary"));
body.push(p("This project set out to make security scanning approachable for the developers and small teams who most need it and least have it. The result, Cyber Shield AI, is a complete web platform that unifies static code analysis and dynamic website analysis, enriches every finding with AI-generated explanations, severity rankings, and remediations, and wraps the whole in accounts, history, progress tracking, PDF reporting, and administration — all delivered behind a coherent, modern interface and a defensively engineered backend."));

body.push(h2("10.2 Achievements"));
body.push(p("Measured against the objectives of Chapter 1, the project succeeded on every count:"));
body.push(bullet("A static scanner detecting eleven CWE-mapped vulnerability classes in source code."));
body.push(bullet("A website scanner performing safe passive checks and ownership-gated active checks."));
body.push(bullet("A hybrid AI layer that explains, ranks, and recommends — running locally by default and upgrading to the Claude API automatically."));
body.push(bullet("Accounts, persistent history, a security-score trend, PDF export, and an administrative module with user blocking."));
body.push(bullet("A defensively engineered backend with authentication, SSRF protection, rate limiting, and ownership verification."));
body.push(bullet([t("A quantitative evaluation on a labelled benchmark achieving "), b("100% recall and an F1-score of 92.3%"), t(", with transparent error analysis.")]));

body.push(h2("10.3 Limitations"));
body.push(p("The project is honest about what it does not yet do. The static scanner uses pattern rules rather than full data-flow analysis, which is the source of its small number of false positives. The AI layer's precision contribution has been architected and its training dataset seeded, but not yet measured against the raw scanner. The evaluation benchmark, while balanced and informative, is modest in size. None of these limitations undermines the delivered platform; each defines a clear next step."));

body.push(h2("10.4 Future Work"));
body.push(p("The most valuable next experiment follows directly from the evaluation: enable the Claude-API filter and measure the improvement in precision over the raw scanner, quantifying the AI layer's contribution. Beyond that, the roadmap includes training a dedicated model on the accumulated dataset; benchmarking the scanner against an established suite such as the OWASP Benchmark and against a reference tool such as Semgrep; integrating a heavier external analysis engine for data-flow-aware detection; running each scan in its own isolated container with a shared rate-limit store; and extending the active website checks under the existing ownership-verification safeguards. Each of these builds naturally on the foundation the project has already laid."));

body.push(h2("10.5 Reflection"));
body.push(p("Beyond the technical result, the project was a lesson in engineering discipline. Deciding early to keep the system runnable at every step, to measure rather than assert, and to design security in from the first phase shaped a better outcome than any amount of last-minute effort could have. Equally, choosing to be honest about the platform's limits — reporting a precision below one hundred per cent and naming exactly why — produced a more credible and more useful project than a polished claim of perfection would have. These habits, as much as the code, are what the author carries forward from the work."));
body.push(h2("10.6 Closing Remarks"));
body.push(p("Cyber Shield AI demonstrates that a small, focused platform can make a genuinely useful contribution to security: not by reinventing detection, but by making it understandable and accountable, and by being built and evaluated with the same rigour the problem deserves. The hybrid-AI direction it embodies — deterministic engines for detection, AI for reasoning — aligns with where both the research community and the commercial market are heading, which suggests the approach is not only workable today but well-positioned for tomorrow. The finished platform, its source code, and this documentation together form a complete, defensible graduation project that fulfils every objective it set out to achieve."));
body.push(pageBreak());

// ============================================================ GLOSSARY
body.push(h1("Glossary"));
const glossary = [
  ["AI (Artificial Intelligence)", "Software that performs tasks normally requiring human reasoning; here, explaining and ranking findings."],
  ["CWE", "Common Weakness Enumeration — a catalogue of software weakness types, each with a stable identifier."],
  ["DAST", "Dynamic Application Security Testing — testing a running application from the outside."],
  ["False Positive (FP)", "A safe item wrongly flagged as vulnerable."],
  ["False Negative (FN)", "A genuine vulnerability that the scanner misses."],
  ["LLM", "Large Language Model — an AI model trained on text; the Claude API is one example."],
  ["OWASP", "Open Worldwide Application Security Project — a non-profit that publishes security guidance, including the Top 10."],
  ["PBKDF2", "A standard algorithm for securely hashing passwords with a salt and many iterations."],
  ["Precision", "The fraction of flagged items that are genuinely vulnerable."],
  ["Recall", "The fraction of genuine vulnerabilities that are detected."],
  ["REST API", "A style of web interface in which the client and server exchange JSON over HTTP."],
  ["SAST", "Static Application Security Testing — analysing source code without running it."],
  ["SSRF", "Server-Side Request Forgery — abusing a server to make requests to unintended destinations."],
  ["TLS", "Transport Layer Security — the protocol that secures HTTPS connections."],
  ["Token", "A random string issued on login and sent with later requests to prove identity."],
];
glossary.forEach(([term, def]) => body.push(new Paragraph({ spacing: { after: 90, line: 264 },
  children: [t(term + " — ", { bold: true }), t(def)] })));
body.push(pageBreak());

// ============================================================ REFERENCES
body.push(h1("References"));
const refs = [
  "The MITRE Corporation, \"Common Weakness Enumeration (CWE),\" cwe.mitre.org.",
  "OWASP Foundation, \"OWASP Top 10 Web Application Security Risks,\" owasp.org/www-project-top-ten.",
  "OWASP Foundation, \"OWASP ZAP (Zed Attack Proxy),\" www.zaproxy.org.",
  "Semgrep, \"Semgrep — Static analysis at ludicrous speed,\" semgrep.dev.",
  "PyCQA, \"Bandit — a security linter for Python,\" bandit.readthedocs.io.",
  "SonarSource, \"SonarQube,\" www.sonarsource.com/products/sonarqube.",
  "Snyk, \"Smarter AppSec: How AI is revolutionizing web application scanning,\" snyk.io.",
  "Invicti, \"How AI enhances DAST on the Invicti platform,\" www.invicti.com.",
  "Astra Security, \"AI-powered vulnerability scanner,\" www.getastra.com/ai-vulnerability-scanner.",
  "Checkmarx, \"Open-source vs. premium SAST tools,\" checkmarx.com.",
  "\"ZeroFalse: Improving Precision in Static Analysis with LLMs,\" arXiv:2510.02534, 2025.",
  "Wen et al., \"LLM4SA: Mitigating false positives in static analysis with large language models,\" 2024.",
  "\"Sifting the Noise: A Comparative Study of LLM Agents in Vulnerability False-Positive Filtering,\" arXiv:2601.22952, 2026.",
  "\"LLMpatronous: Harnessing the Power of LLMs for Vulnerability Detection,\" arXiv:2504.18423, 2025.",
  "Sebastián Ramírez, \"FastAPI documentation,\" fastapi.tiangolo.com.",
  "SQLAlchemy, \"The Python SQL Toolkit and Object Relational Mapper,\" www.sqlalchemy.org.",
  "Anthropic, \"Claude API documentation,\" docs.anthropic.com.",
];
refs.forEach((r, i) => body.push(new Paragraph({ spacing: { after: 90, line: 264 },
  children: [t(`[${i + 1}] `, { bold: true }), t(r)] })));
body.push(pageBreak());

// ============================================================ APPENDICES
body.push(h1("Appendix A: Installation and Running"));
body.push(p("The platform runs from a Python virtual environment. The following steps start it locally:"));
body.push(...code([
  "# 1. Clone the repository",
  "git clone https://github.com/almograbe20/cyber-shield-ai.git",
  "cd cyber-shield-ai",
  "",
  "# 2. Create a virtual environment and install dependencies",
  "python -m venv .venv",
  ".venv\\Scripts\\pip install -r requirements.txt",
  "",
  "# 3. Run the server",
  ".venv\\Scripts\\python -m uvicorn backend.main:app --port 8000",
  "",
  "# 4. Open http://localhost:8000 in a browser",
]));
body.push(p([b("Administrator account (demo): "), t("username cyber_shield@gmail.com, password admin123. These are configurable through the ADMIN_EMAIL and ADMIN_PASSWORD environment variables and should be changed for any public deployment.")]));
body.push(p([b("Enabling the Claude API: "), t("set the ANTHROPIC_API_KEY environment variable (for example in a .env file) and restart the server; the AI-mode indicator will switch to \"Claude API\" automatically.")]));

body.push(h1("Appendix B: Project Structure"));
body.push(...code([
  "cyber-shield-ai/",
  "  backend/",
  "    main.py          FastAPI server + API endpoints",
  "    scanner.py       static code scanner (11 CWE rules)",
  "    web_scanner.py   website scanner + SSRF guard",
  "    ai_analysis.py   hybrid AI layer (local / Claude)",
  "    db.py            SQLAlchemy models (User, Scan)",
  "    auth.py          PBKDF2 auth + session tokens",
  "    rate_limit.py    request rate limiting",
  "    bootstrap.py     admin bootstrap + migrations",
  "  frontend/          HTML / CSS / JavaScript interface",
  "  evaluation/        labelled dataset + metrics harness",
  "  docs/              this documentation",
  "  Dockerfile         container image (non-root)",
  "  requirements.txt   Python dependencies",
]));

body.push(h1("Appendix C: API Reference (Examples)"));
body.push(p("The following examples illustrate the request and response shapes of the two main scan endpoints. All scan endpoints require the Authorization: Bearer <token> header."));
body.push(h3("Register"));
body.push(...code([
  'POST /api/register',
  '{ "username": "alice", "password": "s3cret!" }',
  '',
  '200 OK',
  '{ "token": "9f8a7b...", "username": "alice" }',
]));
body.push(h3("Scan source code"));
body.push(...code([
  'POST /api/scan      (Authorization: Bearer <token>)',
  '{ "code": "query = \\"SELECT ...\\" + name", "filename": "app.py" }',
  '',
  '200 OK',
  '{ "security_score": 75, "total_findings": 1,',
  '  "summary": { "critical": 1, "high": 0, ... },',
  '  "ai_summary": "Scanned 1 line ...",',
  '  "findings": [ { "id": "SQLI-002", "cwe": "CWE-89",',
  '      "severity": "critical", "line": 1,',
  '      "ai_explanation": "...", "remediation": "..." } ],',
  '  "saved": true }',
]));
body.push(h3("Scan a website"));
body.push(...code([
  'POST /api/web-scan  (Authorization: Bearer <token>)',
  '{ "url": "example.com", "active": false }',
  '',
  '200 OK',
  '{ "target": "https://example.com", "scan_type": "passive",',
  '  "security_score": 69, "total_findings": 6,',
  '  "findings": [ { "id": "WEB-HDR-001",',
  '      "title": "Missing HSTS header", "cwe": "CWE-319" } ] }',
]));

body.push(h1("Appendix D: The Evaluation Dataset"));
body.push(p("The benchmark used in Chapter 7 contains 24 labelled samples. The twelve vulnerable samples each contain a known weakness mapped to an expected CWE; the twelve safe samples should raise no finding. The two safe samples marked with an asterisk are deliberate \"hard negatives\" that stress-test precision."));
body.push(makeTable(
  ["#", "Sample", "Label", "Expected CWE"],
  [
    ["1", "SQL injection (string concat)", "Vulnerable", "CWE-89"],
    ["2", "SQL injection (f-string)", "Vulnerable", "CWE-89"],
    ["3", "OS command injection", "Vulnerable", "CWE-78"],
    ["4", "eval of user input", "Vulnerable", "CWE-95"],
    ["5", "XSS via innerHTML", "Vulnerable", "CWE-79"],
    ["6", "Hardcoded password", "Vulnerable", "CWE-798"],
    ["7", "Exposed AWS key", "Vulnerable", "CWE-798"],
    ["8", "MD5 hashing", "Vulnerable", "CWE-327"],
    ["9", "pickle.loads", "Vulnerable", "CWE-502"],
    ["10", "DEBUG = True", "Vulnerable", "CWE-489"],
    ["11", "TLS verify = False", "Vulnerable", "CWE-295"],
    ["12", "Math.random token", "Vulnerable", "CWE-338"],
    ["13", "Parameterised query (?)", "Safe", "—"],
    ["14", "Secret from environment", "Safe", "—"],
    ["15", "SHA-256 hashing", "Safe", "—"],
    ["16", "textContent (no XSS)", "Safe", "—"],
    ["17", "secrets.token_hex", "Safe", "—"],
    ["18", "yaml.safe_load", "Safe", "—"],
    ["19", "Plain arithmetic", "Safe", "—"],
    ["20", "HTTPS default verify", "Safe", "—"],
    ["21", "bcrypt hashing", "Safe", "—"],
    ["22", "DEBUG from environment", "Safe", "—"],
    ["23", "subprocess list args *", "Safe", "—"],
    ["24", "Parameterised query (%s) *", "Safe", "—"],
  ],
  [700, 4360, 2000, 2300]
));

body.push(h1("Appendix E: Example AI Report"));
body.push(p("The following is a representative AI-generated report for the built-in vulnerable sample, illustrating the plain-language explanation, severity ranking, and remediation the platform produces for each finding."));
body.push(...code([
  'AI Summary: Scanned 23 lines of python. Result: 5 issues',
  '(critical: 2, high: 1, medium: 2, low: 0). Security score',
  '28/100. Start with the critical issues immediately.',
  '',
  '[CRITICAL] User input concatenated into SQL query (CWE-89)',
  '  Explanation: A SQL query is assembled by concatenating',
  '  text with a variable instead of using safe parameters,',
  '  allowing an attacker to alter the query.',
  '  How to fix: Use parameterised queries (?, %s) and pass',
  '  values as parameters.',
  '',
  '[CRITICAL] OS Command Injection (CWE-78)',
  '  Explanation: A shell command is built with untrusted',
  '  input, allowing arbitrary commands to run.',
  '  How to fix: Avoid shells; pass a fixed argument list.',
  '',
  '[HIGH] Hardcoded secret / password in code (CWE-798)',
  '  How to fix: Move secrets to environment variables.',
]));
body.push(pageBreak());

body.push(h1("Appendix F: Security Headers Reference"));
body.push(p("The website scanner checks for the HTTP response headers below. This reference explains what each header does and why its absence is a weakness, and is the knowledge encoded in the scanner's website rules."));
body.push(makeTable(
  ["Header", "Purpose", "Risk if missing"],
  [
    ["Strict-Transport-Security", "Forces browsers to use HTTPS for the site.", "Users may connect over plain HTTP and be intercepted."],
    ["Content-Security-Policy", "Restricts which sources of script and content are allowed.", "Weaker defence against cross-site scripting and injection."],
    ["X-Frame-Options", "Prevents the page being framed by other sites.", "Exposure to clickjacking attacks."],
    ["X-Content-Type-Options", "Stops the browser from MIME-sniffing responses.", "Content may be interpreted as an unintended, dangerous type."],
    ["Referrer-Policy", "Controls how much referrer information is shared.", "Sensitive URLs may leak to third-party sites."],
    ["Set-Cookie flags", "Secure, HttpOnly and SameSite protect cookies.", "Session cookies can be stolen or sent cross-site."],
  ],
  [2600, 3700, 3060]
));

body.push(h1("Appendix G: CWE Quick Reference"));
body.push(p("Every finding the platform reports is mapped to one of the CWE identifiers below. This reference gives a one-line description of each, so a reader can connect any finding to the authoritative weakness catalogue."));
body.push(makeTable(
  ["CWE", "Name", "One-line description"],
  [
    ["CWE-89", "SQL Injection", "Untrusted input alters the structure of a database query."],
    ["CWE-78", "OS Command Injection", "Untrusted input reaches an operating-system shell command."],
    ["CWE-79", "Cross-Site Scripting", "Untrusted input is rendered in a page and runs as script."],
    ["CWE-95", "Code Injection (eval)", "Untrusted input is executed as code."],
    ["CWE-798", "Use of Hardcoded Credentials", "Secrets are embedded directly in source code."],
    ["CWE-327", "Broken/Weak Cryptography", "An insecure cryptographic algorithm is used."],
    ["CWE-502", "Insecure Deserialisation", "Untrusted data is deserialised into objects."],
    ["CWE-489", "Active Debug Code", "Debugging features are enabled in production."],
    ["CWE-295", "Improper Certificate Validation", "TLS certificates are not properly verified."],
    ["CWE-338", "Weak PRNG", "A non-cryptographic random generator is used for security."],
    ["CWE-319", "Cleartext Transmission", "Sensitive data is sent without encryption (no HTTPS/HSTS)."],
    ["CWE-614", "Sensitive Cookie without Secure flag", "Cookies lack Secure/HttpOnly/SameSite protection."],
    ["CWE-200", "Information Exposure", "The system reveals information useful to an attacker."],
  ],
  [1300, 3600, 4460]
));

body.push(h1("Appendix H: Tools and Dependencies"));
body.push(p("The platform is built on a small, mainstream set of free and open-source tools and libraries, listed below for reproducibility."));
body.push(makeTable(
  ["Component", "Role"],
  [
    ["Python 3.11", "Primary backend language."],
    ["FastAPI", "Web framework and REST API layer."],
    ["Uvicorn", "ASGI server that runs the application."],
    ["SQLAlchemy", "Object-relational mapper over SQLite."],
    ["SQLite", "Embedded relational database."],
    ["python-dotenv", "Loads configuration from a .env file."],
    ["requests", "HTTP client used by the website scanner."],
    ["anthropic", "Optional client library for the Claude API."],
    ["Docker", "Containerised, non-root deployment."],
    ["Git / GitHub", "Version control and public hosting."],
    ["HTML / CSS / JavaScript", "Framework-free frontend."],
  ],
  [3000, 6360]
));

body.push(h1("Appendix I: Detailed Future-Work Roadmap"));
body.push(p("The limitations identified in Chapter 10 translate into a concrete, prioritised roadmap. Each item builds on the foundation already in place."));
body.push(num("Measure the AI filter. Enable the Claude-API layer, run it over the labelled benchmark, and report the change in precision against the raw scanner — the single most valuable next experiment, directly enabled by the accumulated dataset and defined metrics."));
body.push(num("Train a dedicated model. Use the growing dataset.jsonl corpus to fine-tune or train a lightweight classifier specialised for the platform's finding types, reducing dependence on an external API."));
body.push(num("Expand the benchmark. Evaluate against an established external suite such as the OWASP Benchmark, and add more languages and CWE categories, to strengthen external validity."));
body.push(num("Deepen detection. Integrate a data-flow-aware engine (for example Semgrep) as an additional finding source, and correlate and deduplicate its results with the built-in rules through the AI layer."));
body.push(num("Harden deployment. Run each scan in its own ephemeral container, and move the rate-limit and session stores to a shared backend to support horizontal scaling."));
body.push(num("Extend website checks. Add further active checks under the existing ownership-verification safeguards, broadening dynamic coverage without compromising the platform's defensive posture."));
body.push(num("Team features. Introduce shared workspaces, scheduled re-scans, and continuous-integration hooks so that scanning becomes part of a development workflow rather than a manual step."));
body.push(pageBreak());

// ====================================================================
// FRONT MATTER
// ====================================================================
const front = [];

// ---------- TITLE PAGE ----------
front.push(
  new Paragraph({ spacing: { before: 1400 }, children: [] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 120 },
    children: [new TextRun({ text: "🛡  CYBER SHIELD AI", bold: true, size: 64, color: ACCENT, font: "Calibri" })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 400 },
    children: [new TextRun({ text: "AI-Powered Web Platform for Security Vulnerability Detection", size: 30, color: DARK, font: "Calibri" })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 100 },
    children: [new TextRun({ text: "Graduation Project Documentation", italics: true, size: 26, color: GREY, font: "Calibri" })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 600, after: 60 },
    children: [new TextRun({ text: "Detecting, explaining, and ranking vulnerabilities in", size: 22, color: GREY, font: "Calibri" })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 500 },
    children: [new TextRun({ text: "source code and live websites using Artificial Intelligence", size: 22, color: GREY, font: "Calibri" })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, border: { top: { style: BorderStyle.SINGLE, size: 6, color: "CCCCCC", space: 10 } }, spacing: { before: 400, after: 80 },
    children: [new TextRun({ text: "Project Repository", bold: true, size: 22, font: "Calibri", color: DARK })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 300 },
    children: [new TextRun({ text: "https://github.com/almograbe20/cyber-shield-ai", size: 22, color: ACCENT, font: "Calibri" })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 60 }, children: [new TextRun({ text: "Author: ____________________", size: 22, font: "Calibri" })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 60 }, children: [new TextRun({ text: "Supervisor: ____________________", size: 22, font: "Calibri" })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 60 }, children: [new TextRun({ text: "Department of Computer Science / Cyber Security", size: 22, font: "Calibri" })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ text: "Academic Year 2025 – 2026", size: 22, font: "Calibri" })] }),
  pageBreak(),
);

// ---------- DECLARATION ----------
front.push(h1("Declaration"));
front.push(p("I hereby declare that this graduation project, titled \"Cyber Shield AI — An AI-Powered Web Platform for Security Vulnerability Detection,\" is the result of my own work, except where explicit reference is made to the work of others. The platform described in this report was designed, implemented, tested, and evaluated by the author. The source code is publicly available in the project repository. All external sources, tools, and research consulted are acknowledged in the References."));
front.push(new Paragraph({ spacing: { before: 600 }, children: [t("Signature: ____________________        Date: ____________________")] }));
front.push(pageBreak());

// ---------- ACKNOWLEDGEMENTS ----------
front.push(h1("Acknowledgements"));
front.push(p("I would like to express my sincere gratitude to my project supervisor for their invaluable guidance, patience, and encouragement throughout the course of this work. Their feedback shaped both the technical direction and the academic rigour of this project. I am also grateful to the faculty and staff of the department for the foundation of knowledge on which this project was built, and to my family and friends for their constant support and motivation. Finally, I acknowledge the open-source community, whose tools and freely shared knowledge made a project of this scope possible for a single student to build."));
front.push(pageBreak());

// ---------- ABSTRACT ----------
front.push(h1("Abstract"));
front.push(p([t("Modern software and the websites built on top of it ship faster than most teams can secure them. Independent developers, start-ups, and small teams rarely have a dedicated security specialist, and the professional tools that could help are often complex, noisy, and expensive. "), b("Cyber Shield AI"), t(" is a web platform that lowers this barrier. It scans a user's source code and their live websites, detects a broad range of security vulnerabilities, and — crucially — uses Artificial Intelligence to explain each finding in plain language, rank it by severity, and recommend a concrete fix.")]));
front.push(p("The platform combines two complementary techniques that the security industry treats as foundational: Static Application Security Testing (SAST), which analyses source code before it runs, and Dynamic Application Security Testing (DAST), which inspects a running website from the outside. On top of both, a hybrid AI layer acts as a reviewing analyst. The system runs fully locally out of the box and transparently upgrades to the Claude API when an API key is provided, while continuously collecting a labelled dataset that can later train a dedicated model."));
front.push(p([t("The system was built in four incremental phases and evaluated quantitatively on a purpose-built labelled benchmark of 24 code samples. It achieved "), b("100% recall, 85.7% precision, a 92.3% F1-score, and 91.7% accuracy"), t(", catching every planted vulnerability with only two false positives. This report documents the full project: its motivation, the related academic and commercial landscape, the requirements, the system design, the implementation of every phase, the security and legal safeguards, the evaluation methodology and results, and a complete visual walkthrough of the finished platform.")]));
front.push(p([b("Keywords: "), t("Cyber Security, Vulnerability Detection, Static Analysis (SAST), Dynamic Analysis (DAST), Artificial Intelligence, Large Language Models, CWE, OWASP, Secure Web Development.")]));
front.push(pageBreak());

// ---------- TABLE OF CONTENTS ----------
front.push(h1("Table of Contents"));
front.push(new TableOfContents("Table of Contents", { hyperlink: true, headingStyleRange: "1-2" }));
front.push(pageBreak());

// ---------- LIST OF FIGURES ----------
front.push(h1("List of Figures"));
figList.forEach((f) => {
  front.push(new Paragraph({ spacing: { after: 70 },
    tabStops: [{ type: TabStopType.RIGHT, position: 9360, leader: "dot" }],
    children: [ t(`Figure ${f.n}.  `, { bold: true }), t(f.caption) ] }));
});
front.push(pageBreak());

// assemble
const children = [...front, ...body];

// ====================================================================
// DOCUMENT
// ====================================================================
const doc = new Document({
  creator: "Cyber Shield AI",
  title: "Cyber Shield AI — Graduation Project Documentation",
  styles: {
    default: {
      document: { run: { font: "Calibri", size: 22, color: "1A2238" } },
      title: { run: { font: "Calibri", size: 56, bold: true, color: ACCENT }, paragraph: { spacing: { after: 240 } } },
      heading1: { run: { font: "Calibri", size: 34, bold: true, color: ACCENT },
        paragraph: { spacing: { before: 280, after: 160 }, keepNext: true,
          border: { bottom: { style: BorderStyle.SINGLE, size: 10, color: "9CC6FF", space: 6 } } } },
      heading2: { run: { font: "Calibri", size: 27, bold: true, color: DARK },
        paragraph: { spacing: { before: 220, after: 110 }, keepNext: true } },
      heading3: { run: { font: "Calibri", size: 23, bold: true, color: GREEN },
        paragraph: { spacing: { before: 160, after: 90 }, keepNext: true } },
    },
  },
  numbering: {
    config: [
      { reference: "bullets", levels: [{ level: 0, format: LevelFormat.BULLET, text: "•", alignment: AlignmentType.LEFT,
        style: { paragraph: { indent: { left: 460, hanging: 260 } } } }] },
      { reference: "nums", levels: [{ level: 0, format: LevelFormat.DECIMAL, text: "%1.", alignment: AlignmentType.LEFT,
        style: { paragraph: { indent: { left: 460, hanging: 260 } } } }] },
    ],
  },
  sections: [{
    properties: { page: { size: { width: 12240, height: 15840 }, margin: { top: 1300, bottom: 1300, left: 1300, right: 1300 } } },
    headers: { default: new Header({ children: [new Paragraph({ alignment: AlignmentType.RIGHT,
      children: [new TextRun({ text: "Cyber Shield AI", size: 16, color: "AAB2C4", font: "Calibri" })] })] }) },
    footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER,
      children: [new TextRun({ children: ["Page ", PageNumber.CURRENT], size: 16, color: "AAB2C4", font: "Calibri" })] })] }) },
    children,
  }],
});

Packer.toBuffer(doc).then((buf) => {
  const out = path.join(__dirname, "Cyber_Shield_AI_Documentation.docx");
  fs.writeFileSync(out, buf);
  console.log("WROTE " + out + " (" + (buf.length / 1024).toFixed(0) + " KB) | figures=" + figList.length);
});
