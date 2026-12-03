# Source and evidence register

**Register reviewed:** 2026-12-02  
**Next scheduled review:** 2027-06-02 (NIST AI RMF status: 2027-03-02)  
These are project review dates, not publisher expiry dates. Revalidate each
source before reuse. An external source does not prove that the simulator
performed the behavior or that an organization meets a control.

## Confidence scale

- **High:** a primary source supports the narrowly stated framework, law, or
  taxonomy fact. It does not validate this project's interpretation.
- **Medium:** a credible source supports background context, but scope,
  methods, version, or transferability is limited.
- **Low / pending:** the precise claim or mapping could not be verified in
  this review. Do not present it as established evidence.

## Register

| ID | Source and owner | Source type and project use | Evidence classification / confidence | Reviewed / next review | Status and limitation |
|---|---|---|---|---|---|
| SRC-01 | [NIST Cybersecurity Framework 2.0](https://www.nist.gov/cyberframework), NIST | Voluntary framework used for educational function/category crosswalks. | Primary framework; high for framework terminology, not for project conformance. | 2026-12-02 / 2027-06-02 | Current page identifies CSF 2.0. Project mapping is an interpretation, not an audit. |
| SRC-02 | [NIST AI Risk Management Framework 1.0](https://www.nist.gov/itl/ai-risk-management-framework), NIST | Voluntary AI risk framework used in GRC and learning materials. | Primary framework; high for version 1.0 structure. | 2026-12-02 / 2027-03-02 | NIST states that AI RMF 1.0 is being revised; recheck before updating the crosswalk. |
| SRC-03 | [NIST AI 600-1, Generative AI Profile](https://doi.org/10.6028/NIST.AI.600-1), NIST | Supplemental GenAI risk-management reference in lessons. | Primary publication; high for its published recommendations, not for scenario validity. | 2026-12-02 / 2027-06-02 | Published July 26, 2024. No live GenAI system is evaluated in this project. |
| SRC-04 | [NIST SP 800-50 Rev. 1](https://csrc.nist.gov/pubs/sp/800/50/r1/final), NIST | Learning-program lifecycle context for the curriculum. | Primary publication; high for the document's stated guidance. | 2026-12-02 / 2027-06-02 | Published September 2024. Curriculum alignment is educational, not an organizational training assessment. |
| SRC-05 | [ATT&CK T1110: Brute Force](https://attack.mitre.org/techniques/T1110/), MITRE | Technique label for a synthetic repeated-authentication-failure pattern. | Primary taxonomy; high for the taxonomy description, medium for this illustrative mapping. | 2026-12-02 / 2027-06-02 | The fixture does not attempt authentication. A mapping is not proof that the technique occurred. |
| SRC-06 | [MITRE ATLAS](https://atlas.mitre.org/), [2023 technique announcement](https://github.com/mitre-atlas/atlas-website/blob/e8052a5e1efbd4e36f513d6d7b7577419ba74419/public/content/update-files/2023-10.md), and [September 2026 change history](https://github.com/mitre-atlas/atlas-website/blob/e8052a5e1efbd4e36f513d6d7b7577419ba74419/public/content/update-files/2026-09.md), MITRE | AI-threat taxonomy referenced by the synthetic assistant scenario. | Primary taxonomy; high that `AML.T0051` was published as LLM Prompt Injection; medium for current detail/version semantics. | 2026-12-02 / 2027-03-02 | The official 2026 change history lists the updated `AML.T0051.001` indirect sub-technique. The direct technique URL returned 404 during this review; retain the illustrative parent mapping and revalidate the canonical page at the next review. |
| SRC-07 | [“We're gonna need cybersecurity in 2027...”](https://www.youtube.com/watch?v=Pi6GYZQf9Gk), CodeHead | Creator commentary used for a summarized industry-outlook lesson. | Secondary commentary; high for the attributed themes, low for unverified forecasts, statistics, and causal claims. | 2026-12-02 / 2027-03-02 | Video dated November 28, 2026. Treat hiring, incident, and technology claims as claims by the creator unless independently verified from primary evidence. |
| SRC-08 | [Cyber Resilience Act, Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj), European Union | Legal source referenced in the industry-outlook lesson. | Official legal-source citation; no project legal interpretation. | 2026-12-02 / 2027-03-02 | The page did not return readable text in this review. Confirm product scope, duties, and dates with qualified counsel; this project is not a conformity assessment. |
| SRC-09 | [NICE Framework Resource Center](https://www.nist.gov/itl/applied-cybersecurity/nice/nice-framework-resource-center), NIST | Workforce-role and skills vocabulary in the industry-outlook lesson. | Primary workforce framework; high for its stated purpose. | 2026-12-02 / 2027-06-02 | It is a common language, not a forecast of hiring demand or a guarantee of employer requirements. |
| SRC-10 | [Future of Jobs Report 2025](https://www.weforum.org/publications/the-future-of-jobs-report-2025/), World Economic Forum | Broad labor-market context cited in the industry outlook. | Secondary survey/report; medium for its stated sample and findings, low for local cybersecurity forecasts. | 2026-12-02 / 2027-06-02 | The source could not be retrieved in this review (HTTP 403). Do not quote figures until its methodology, scope, and publication are rechecked. |
| SRC-11 | [Information Security Analysts](https://www.bls.gov/ooh/computer-and-information-technology/information-security-analysts.htm), U.S. Bureau of Labor Statistics | U.S. occupational context cited in the industry outlook. | Primary government labor data; medium for the page's defined U.S. scope. | 2026-12-02 / 2027-06-02 | The source could not be retrieved in this review (HTTP 403). Recheck the page and data period before quoting outlook figures. |

## What is observed, demonstrated, and forecast

| Evidence class | Examples in this project | What may be claimed |
|---|---|---|
| Observed in a cited source | Framework language, publication metadata, and the themes explicitly stated in the CodeHead video | Attribute the statement to its source and state the source's date and limits. |
| Demonstrated in this lab | Authored deterministic events, virtual decoy hits, rule findings, and benchmark results | Claim only that the specified synthetic fixture produced the measured result under the recorded versions. |
| Forecast or interpretation | Future role demand, AI-enabled threat evolution, and inferred relevance of a framework to a scenario | Label as a forecast or project interpretation; do not treat it as observed incident evidence. |

External reports and feeds are review inputs only. They never update scenarios,
rules, or response behavior automatically. The local scenario and analyst
review logs use synthetic labels, are not authenticated or tamper-evident, and
must not contain real personal, corporate, or incident data.
