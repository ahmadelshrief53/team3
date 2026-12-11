import ollama
import json
import os
from pypdf import PdfReader

# ============ المسارات ============
MITRE_FILE_PATH = "enterprise-attack.json"
REPORT_PDF_PATH = "report.pdf"

# ============ خريطة أنواع الهجمات -> تقنيات MITRE ============
ALERT_TO_TECHNIQUE = {
    "Port Scan": "T1046",
    "ICMP Flood": "T1498",
}


# ============ تحميل بيانات MITRE وبناء قاعدة المعرفة ============
def load_mitre_knowledge(file_path):
    """يقرأ ملف STIX الرسمي ويبني قاموس تقنيات + mitigations"""
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"MITRE file not found at: {file_path}")

    with open(file_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    objects = data.get("objects", [])
    techniques = {}

    # 1) اجمع كل التقنيات (attack-pattern)
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue

        tech_id = None
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                tech_id = ref.get("external_id")
                break
        if not tech_id:
            continue

        tactic = ""
        for kcp in obj.get("kill_chain_phases", []):
            if kcp.get("kill_chain_name") == "mitre-attack":
                tactic = kcp.get("phase_name", "")
                break

        techniques[tech_id] = {
            "technique_id": tech_id,
            "name": obj.get("name", ""),
            "tactic": tactic,
            "description": obj.get("description", "")[:500],
            "mitigations": [],
            "_stix_id": obj["id"],
        }

    # 2) اربط الـ mitigations بالتقنيات
    mitigations_map = {}
    for obj in objects:
        if obj.get("type") == "course-of-action":
            m_id = None
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    m_id = ref.get("external_id")
                    break
            if m_id:
                mitigations_map[obj["id"]] = {
                    "external_id": m_id,
                    "name": obj.get("name", ""),
                    "description": obj.get("description", ""),
                }

    for obj in objects:
        if obj.get("type") != "relationship":
            continue
        if obj.get("relationship_type") != "mitigates":
            continue

        source_ref = obj.get("source_ref")
        target_ref = obj.get("target_ref")
        mit = mitigations_map.get(source_ref)
        if not mit:
            continue

        for tech_id, tech in techniques.items():
            if target_ref == tech["_stix_id"]:
                tech["mitigations"].append(
                    f"{mit['external_id']}: {mit['name']} - {mit['description'][:200]}"
                )

    return techniques


# ============ استخراج النص من ملف PDF ============
def read_pdf_report(file_path):
    """يستخرج النص من ملف PDF ويعيده كنص واحد"""
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Report PDF not found: {file_path}")

    reader = PdfReader(file_path)
    text_parts = []
    for page_num, page in enumerate(reader.pages, 1):
        page_text = page.extract_text()
        if page_text:
            text_parts.append(page_text.strip())

    full_text = "\n".join(text_parts).strip()
    if not full_text:
        raise ValueError(
            "No extractable text found in the PDF. "
            "It may be a scanned image or contain only tables/graphics."
        )
    return full_text


# ============ بناء الـ Prompt من نص التقرير ============
def build_prompt_from_report(report_text, knowledge_base):
    """Builds a prompt that feeds the PDF report text + relevant MITRE context"""
    # اقتطاع نص التقرير لو طويل جداً (لتجنب تجاوز سياق الموديل الصغير)
    max_report_chars = 4000
    if len(report_text) > max_report_chars:
        report_text = report_text[:max_report_chars] + "\n... [report truncated]"

    # ابحث عن تقنيات MITRE ذات صلة بناءً على كلمات مفتاحية في التقرير
    relevant_mitre_lines = []
    keywords_map = {
        "T1046": ["port scan", "port scanning", "syn scan", "nmap", "service discovery"],
        "T1498": ["icmp flood", "ping flood", "denial of service", "dos", "flood"],
    }
    lower_report = report_text.lower()
    for tech_id, keywords in keywords_map.items():
        if any(kw in lower_report for kw in keywords):
            if tech_id in knowledge_base:
                tech = knowledge_base[tech_id]
                mitigations_text = "\n".join(
                    [f"  - {m}" for m in tech["mitigations"][:3]]
                ) or "  - No mitigations recorded"
                relevant_mitre_lines.append(
                    f"- {tech['technique_id']} ({tech['name']}, Tactic: {tech['tactic']})\n"
                    f"  Description: {tech['description']}\n"
                    f"  Mitigations:\n{mitigations_text}"
                )

    mitre_context = "\n".join(relevant_mitre_lines) if relevant_mitre_lines else "- No specific MITRE technique matched."

    prompt = f"""You are a cybersecurity analyst. Analyze the following security report.

### Security Report (extracted from PDF):
{report_text}

### Relevant MITRE ATT&CK Context:
{mitre_context}

### Required Output (English, max 2 lines per section):
1. Attack Explanation
2. Severity Assessment
3. Immediate Actions (3 bullet points)
4. Long-term Recommendations (3 bullet points)

Do NOT repeat any sentence. Do NOT write introductions. Start directly."""
    return prompt


# ============ إرسال التقرير إلى Ollama والحصول على التحليل ============
def analyze_report_with_ollama(report_text, knowledge_base):
    """Sends the PDF report text to Ollama and returns the analysis"""
    prompt = build_prompt_from_report(report_text, knowledge_base)

    try:
        print("⏳ Sending report to Ollama for analysis...")
        response = ollama.chat(
            model="llama3.2:3b",
            messages=[{"role": "user", "content": prompt}],
            options={
                "temperature": 0.3,
                "num_predict": 700,
                "repeat_penalty": 1.15,
                "top_p": 0.9,
            },
        )
        content = response.get("message", {}).get("content", "").strip()
        return content or "⚠️ The model returned no content."
    except Exception as e:
        return f"❌ Error connecting to Ollama: {e}\nMake sure Ollama is running."


def main():
    print("=" * 70)
    print("🤖 ORVEX AI Analyzer - PDF Security Report Analyzer")
    print("=" * 70)

    # 1) تحميل قاعدة معرفة MITRE
    print("📂 Loading MITRE data...")
    try:
        knowledge_base = load_mitre_knowledge(MITRE_FILE_PATH)
        print(f"✅ Loaded {len(knowledge_base)} techniques from MITRE ATT&CK")
    except Exception as e:
        print(f"❌ Failed to load MITRE data: {e}")
        return

    # 2) قراءة تقرير PDF
    print("📂 Reading PDF report...")
    try:
        report_text = read_pdf_report(REPORT_PDF_PATH)
        print(f"✅ Extracted {len(report_text)} characters from PDF")
    except Exception as e:
        print(f"❌ Failed to read PDF: {e}")
        return

    # 3) تحليل التقرير عبر Ollama
    ai_analysis = analyze_report_with_ollama(report_text, knowledge_base)

    print("\n📝 AI Report:")
    print("=" * 70)
    print(ai_analysis)
    print("=" * 70)


if __name__ == "__main__":
    main()