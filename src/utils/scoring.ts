export interface RiskContribution {
  ruleId: string;
  ruleName: string;
  points: number;
  relatedFinding: string;
  explanation: string;
}

export interface RiskScoreResult {
  totalScore: number;
  contributions: RiskContribution[];
  riskLevel: "Low" | "Medium" | "High" | "Critical";
}

export interface AnalysisFindings {
  fileName: string;
  fileSize: number;
  claimedExtension: string;
  detectedType: string;
  entropy: number;
  mismatchFinding: { mismatch: boolean; severity: string; description: string } | null;
  matchedDefensiveRules?: { rule: { id: string; name: string; severity: string }; matchedPattern: string }[];
  peInspection?: {
    status: string;
    suspiciousApis: string[];
    writableExecutableSections: { name: string; characteristics: string }[];
  } | null;
  pdfInspection?: {
    status: string;
    tokenCounts: { [token: string]: number };
    totalTokensFound: number;
  } | null;
  archiveInspection?: {
    status: string;
    executablesCount: number;
    entries: { filename: string; isExecutable: boolean }[];
  } | null;
  extractedStrings?: { text: string; type: string }[];
  iocs?: { type: string; value: string; confidence?: string }[];
  integrityFailure?: boolean;
}

/**
 * Calculates a deterministic risk score from 0 to 100 based on file analysis findings.
 * Does not mutate the original findings.
 */
export function calculateRiskScore(findings: AnalysisFindings): RiskScoreResult {
  const contributions: RiskContribution[] = [];
  let rawScore = 0;

  const {
    claimedExtension = "",
    detectedType = "",
    entropy = 0,
    mismatchFinding,
    matchedDefensiveRules = [],
    peInspection,
    pdfInspection,
    archiveInspection,
    extractedStrings = [],
    iocs = [],
    integrityFailure = false
  } = findings;

  const claimExtLower = claimedExtension.toLowerCase();
  const detectTypeLower = detectedType.toLowerCase();

  // 1. Executable extension mismatch: +30
  if (mismatchFinding && mismatchFinding.mismatch === true) {
    contributions.push({
      ruleId: "EXT_MISMATCH",
      ruleName: "Executable Extension Mismatch",
      points: 30,
      relatedFinding: `Claimed: '${claimedExtension}' | Detected: '${detectedType}'`,
      explanation: `The file's declared extension does not match its detected signatures (${detectedType}). This indicates deliberate camouflage or defense evasion.`
    });
    rawScore += 30;
  }

  // 2. High-severity detection rule match: +35
  const highSeverityRules = matchedDefensiveRules.filter(
    m => m.rule.severity === "high" || m.rule.severity === "critical"
  );
  highSeverityRules.forEach(m => {
    contributions.push({
      ruleId: `HIGH_SEVERITY_RULE_${m.rule.id}`,
      ruleName: `High-Severity Detection Rule Match: ${m.rule.name}`,
      points: 35,
      relatedFinding: `Rule: ${m.rule.id} | Matched Pattern: "${m.matchedPattern}"`,
      explanation: `A high-severity defensive pattern rule '${m.rule.name}' was triggered by the analysis engine.`
    });
    rawScore += 35;
  });

  // 3. Medium-severity detection rule match: +20
  const mediumSeverityRules = matchedDefensiveRules.filter(
    m => m.rule.severity === "medium"
  );
  mediumSeverityRules.forEach(m => {
    contributions.push({
      ruleId: `MEDIUM_SEVERITY_RULE_${m.rule.id}`,
      ruleName: `Medium-Severity Detection Rule Match: ${m.rule.name}`,
      points: 20,
      relatedFinding: `Rule: ${m.rule.id} | Matched Pattern: "${m.matchedPattern}"`,
      explanation: `A medium-severity defensive pattern rule '${m.rule.name}' was triggered by the analysis engine.`
    });
    rawScore += 20;
  });

  // 4. Suspicious PowerShell pattern: +20
  const hasPowerShellString = extractedStrings.some(s => {
    const textLower = s.text.toLowerCase();
    return (
      textLower.includes("powershell") ||
      textLower.includes("pwsh") ||
      textLower.includes("invoke-expression") ||
      textLower.includes("-nop") ||
      textLower.includes("-noni") ||
      textLower.includes("-enc") ||
      textLower.includes("bypass")
    );
  });
  if (hasPowerShellString) {
    contributions.push({
      ruleId: "SUSPICIOUS_POWERSHELL",
      ruleName: "Suspicious PowerShell Pattern",
      points: 20,
      relatedFinding: "PowerShell keyword or invocation argument detected in extracted strings.",
      explanation: "Extracted strings contain scripting keywords typical of PowerShell shell stages or obfuscated download stagers."
    });
    rawScore += 20;
  }

  // 5. Suspicious executable inside an archive: +20
  if (archiveInspection && archiveInspection.executablesCount > 0) {
    contributions.push({
      ruleId: "ARCHIVE_EXECUTABLE",
      ruleName: "Suspicious Executable Inside Archive",
      points: 20,
      relatedFinding: `Archive contains ${archiveInspection.executablesCount} executable(s) or script(s).`,
      explanation: "Executable files (.exe, .dll, .bat, etc.) packed inside compressed archives are highly indicative of phishing attachment stagers designed to bypass standard gateways."
    });
    rawScore += 20;
  }

  // 6. Suspicious PE API group: +10
  if (peInspection && peInspection.suspiciousApis && peInspection.suspiciousApis.length > 0) {
    contributions.push({
      ruleId: "PE_SUSPICIOUS_API",
      ruleName: "Suspicious PE API Group",
      points: 10,
      relatedFinding: `Detected ${peInspection.suspiciousApis.length} risky system API(s): ${peInspection.suspiciousApis.slice(0, 3).join(", ")}`,
      explanation: "Binary includes imports or references to system APIs commonly abused for remote memory manipulation or injection (e.g., VirtualAllocEx, WriteProcessMemory)."
    });
    rawScore += 10;
  }

  // 7. Very high entropy: +15
  if (entropy >= 7.5) {
    contributions.push({
      ruleId: "HIGH_ENTROPY",
      ruleName: "Very High Entropy",
      points: 15,
      relatedFinding: `Measured Shannon Entropy: ${entropy.toFixed(3)}`,
      explanation: "File entropy is extremely high (>= 7.5), indicating that the binary structure is likely packed, compressed, or encrypted to bypass signature scanners."
    });
    rawScore += 15;
  }

  // 8. PDF JavaScript token: +15
  if (pdfInspection && pdfInspection.tokenCounts) {
    const jsCount = (pdfInspection.tokenCounts["/JavaScript"] || 0) + (pdfInspection.tokenCounts["/JS"] || 0);
    if (jsCount > 0) {
      contributions.push({
        ruleId: "PDF_JAVASCRIPT",
        ruleName: "PDF JavaScript Token",
        points: 15,
        relatedFinding: `Found ${jsCount} active scripting tag(s) (/JavaScript or /JS).`,
        explanation: "PDF contains JavaScript execution blocks, a classic avenue for automated exploit delivery and phishing redirect actions."
      });
      rawScore += 15;
    }
  }

  // 9. PDF Launch action: +30
  if (pdfInspection && pdfInspection.tokenCounts && (pdfInspection.tokenCounts["/Launch"] || 0) > 0) {
    contributions.push({
      ruleId: "PDF_LAUNCH",
      ruleName: "PDF Launch Action",
      points: 30,
      relatedFinding: "Found '/Launch' token inside the PDF document streams.",
      explanation: "The document structure contains standard commands designed to execute external programs or local terminal commands upon opening."
    });
    rawScore += 30;
  }

  // Office format detection helpers
  const officeExtensions = [".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".docm", ".xlsm", ".rtf", ".dotm", ".dot", ".xlsb", ".pptm", ".docb"];
  const isOfficeFile = officeExtensions.includes(claimExtLower) || 
                       detectTypeLower.includes("office") || 
                       detectTypeLower.includes("excel") || 
                       detectTypeLower.includes("word") || 
                       detectTypeLower.includes("powerpoint");

  // 10. Office auto-execution token: +25
  const autoExecKeywords = ["autoopen", "document_open", "autoexec", "workbook_open", "documentopen", "workbookopen", "document_close", "autoclose"];
  const hasAutoExecKeyword = extractedStrings.some(s => {
    const textLower = s.text.toLowerCase();
    return autoExecKeywords.some(kw => textLower.includes(kw));
  });
  if (isOfficeFile && hasAutoExecKeyword) {
    contributions.push({
      ruleId: "OFFICE_AUTO_EXEC",
      ruleName: "Office Auto-Execution Token",
      points: 25,
      relatedFinding: "Auto-execution subroutine strings (e.g. AutoOpen) detected in document.",
      explanation: "Office document metadata or strings contain standard subroutine declarations designed to launch VBA macro execution immediately upon opening."
    });
    rawScore += 25;
  }

  // 11. Office shell or PowerShell reference: +20
  const shellKeywords = ["powershell", "pwsh", "cmd.exe", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "bypass", "cmd "];
  const hasOfficeShellRef = extractedStrings.some(s => {
    const textLower = s.text.toLowerCase();
    return shellKeywords.some(kw => textLower.includes(kw));
  });
  if (isOfficeFile && hasOfficeShellRef) {
    contributions.push({
      ruleId: "OFFICE_SHELL_REF",
      ruleName: "Office Shell/PowerShell Reference",
      points: 20,
      relatedFinding: "Scripting wrapper or command shell reference detected inside Office document.",
      explanation: "The Office file references system binaries used for script execution or host process launching, indicative of custom droppers."
    });
    rawScore += 20;
  }

  // 12. Suspicious external URL: +10
  const hasSuspiciousUrl = iocs.some(ioc => ioc.type === "url" || ioc.type === "domain") || 
                           extractedStrings.some(s => {
                             const textLower = s.text.toLowerCase();
                             return (
                               (textLower.includes("http://") || textLower.includes("https://")) &&
                               (textLower.includes(".exe") ||
                                 textLower.includes(".dll") ||
                                 textLower.includes(".sh") ||
                                 textLower.includes(".bin") ||
                                 textLower.includes(".php") ||
                                 textLower.includes("/download") ||
                                 textLower.includes("payload"))
                             );
                           });
  if (hasSuspiciousUrl) {
    contributions.push({
      ruleId: "SUSPICIOUS_URL",
      ruleName: "Suspicious External URL",
      points: 10,
      relatedFinding: "Suspicious download pathway or remote URL detected in indicators / text strings.",
      explanation: "Document contains explicit references to external domains or paths involving downloadable executable binaries or typical stager URLs."
    });
    rawScore += 10;
  }

  // 13. File integrity verification failure: +40
  if (integrityFailure === true) {
    contributions.push({
      ruleId: "INTEGRITY_FAILURE",
      ruleName: "File Integrity Verification Failure",
      points: 40,
      relatedFinding: "Calculated SHA-256 cryptographic signature mismatch against expected hash.",
      explanation: "The computed file signature does not match the user's expected baseline or published threat intelligence hash, indicating possible code modification or tampering."
    });
    rawScore += 40;
  }

  // Clamp the final score between 0 and 100
  const totalScore = Math.min(100, Math.max(0, rawScore));

  // Determine Risk Level:
  // 0–19: Low, 20–39: Medium, 40–69: High, 70–100: Critical
  let riskLevel: "Low" | "Medium" | "High" | "Critical" = "Low";
  if (totalScore >= 70) {
    riskLevel = "Critical";
  } else if (totalScore >= 40) {
    riskLevel = "High";
  } else if (totalScore >= 20) {
    riskLevel = "Medium";
  }

  return {
    totalScore,
    contributions,
    riskLevel
  };
}
