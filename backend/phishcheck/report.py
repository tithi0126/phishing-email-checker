"""Markdown report. Everything taken from the email is put in code blocks so it cannot act as markup."""


def quoted(text):
    return "```text\n" + str(text).replace("```", "'''") + "\n```"


def markdown(a):
    lines = [f"# Email analysis {a['id']}", "",
             f"Analysed {a['created_at']}. Ruleset {a['ruleset_version']}. SHA-256 of the message: `{a['sha256']}`", "",
             f"**Score {a['score']}/100 ({a['band']}).** The score ranks mail; it is not a probability, and low does not mean safe.", "",
             "## Sender and subject", "", quoted(f"From: {a['from']}\nSubject: {a['subject']}"), "", "## Findings", ""]
    for f in a["findings"]:
        lines += [f"### {f['id']}: {f['title']} (+{f['points']})", "", f"- Why it matters: {f['why']}",
                  f"- Possible impact: {f['impact']}", f"- Recommended action: {f['action']}", "", "Evidence:", "",
                  quoted("\n".join(f["evidence"])), ""]
    if not a["findings"]:
        lines += ["No indicator matched.", ""]
    lines += ["## Authentication", ""]
    auth = a["authentication"]
    rows = [f"{r['method']}: {r['result']} [{r['source']}] {r['domain']} {r['detail']}" for r in auth["computed"]]
    rows += [f"{r['method']}: {r['result']} [reported, {'trusted' if r['trusted'] else 'not trusted'}] {r['domain']} {r['detail']}"
             for r in auth["reported"]]
    return "\n".join(lines + [quoted("\n".join(rows)), ""])
