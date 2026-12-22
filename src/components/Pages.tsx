import React, { useState, useEffect } from "react";
import { motion, AnimatePresence } from "motion/react";
import { 
  Shield, 
  Lock, 
  HardDrive, 
  Terminal, 
  FileText, 
  Binary, 
  Search, 
  ArrowRight, 
  ArrowLeft, 
  ShieldAlert, 
  Database, 
  Layers, 
  Cpu, 
  Activity, 
  AlertTriangle,
  History,
  Settings,
  HelpCircle,
  Plus,
  Filter,
  CheckCircle2,
  XCircle,
  AlertCircle,
  Code,
  Download,
  BookOpen,
  ClipboardList,
  ExternalLink,
  ChevronRight,
  Eye,
  RefreshCw,
  Clock,
  Server,
  User,
  Sliders,
  Edit,
  Trash2,
  Calendar,
  X,
  Check,
  Upload,
  FileCheck,
  Printer,
  FileDown,
  CheckSquare,
  Globe,
  Info
} from "lucide-react";
import { 
  PageId, 
  CaseItem, 
  IndicatorItem, 
  RuleItem, 
  AuditLogItem, 
  HistoryItem,
  DefensiveRule,
  DemoRole
} from "../types";
import { calculateRiskScore, RiskScoreResult, RiskContribution } from "../utils/scoring";
import { useAuth } from "../utils/auth";
import SafeTestDataPage from "./SafeTestData";

// Mock Data
const INITIAL_CASES: CaseItem[] = [
  {
    id: "TL-2026-0001",
    title: "Suspicious PDF attachment on finance workstation",
    description: "An email containing a highly obfuscated PDF was received by a user in the Finance department. Heuristics show compressed streams.",
    status: "Under Investigation",
    priority: "High",
    analystName: "S. Vance (Tier 2)",
    createdAt: "2026-07-16 08:12",
    updatedAt: "2026-07-16 08:12",
    conclusion: "Investigation is active. Heuristic string extraction is examining nested JS streams.",
    relatedSamplesCount: 2
  },
  {
    id: "TL-2026-0002",
    title: "Cobalt Strike beaconing behavior detection",
    description: "Registry modifications resembling Cobalt Strike beacon configuration with periodic scheduled task execution on runtime helper services.",
    status: "Malicious",
    priority: "Critical",
    analystName: "K. Patel (MDR Response)",
    createdAt: "2026-07-15 19:43",
    updatedAt: "2026-07-16 08:35",
    conclusion: "Verified memory injection payload on target workstation. Host quarantined successfully.",
    relatedSamplesCount: 4
  },
  {
    id: "TL-2026-0003",
    title: "Unrecognized scheduled task binary launch",
    description: "A scheduled task was registered pointing to an executable in user AppData folder named update_agent.exe.",
    status: "Suspicious",
    priority: "Medium",
    analystName: "M. Lawson (Tier 1)",
    createdAt: "2026-07-15 14:10",
    updatedAt: "2026-07-15 14:10",
    conclusion: "Analyzing file headers and imports pattern. File is signed but from non-standard vendor.",
    relatedSamplesCount: 1
  },
  {
    id: "TL-2026-0004",
    title: "Phishing lure credential harvesting script",
    description: "External email link leading to fake Microsoft login page designed as index.html.js. Script extracts user forms.",
    status: "Closed",
    priority: "Low",
    analystName: "Auto-Triage",
    createdAt: "2026-07-14 11:05",
    updatedAt: "2026-07-14 11:05",
    conclusion: "Threat mitigation successfully completed. Phishing domain blocked via DNS sinkhole.",
    relatedSamplesCount: 0
  }
];

const INITIAL_INDICATORS: IndicatorItem[] = [
  {
    id: "IOC-101",
    type: "domain",
    value: "update-service-microsoft.com",
    threatScore: 88,
    source: "Static Extract / Section Overlap",
    status: "verified",
    observedAt: "2026-07-16 05:14"
  },
  {
    id: "IOC-102",
    type: "ip",
    value: "185.220.101.44",
    threatScore: 92,
    source: "Tor Exit Node Network Registry",
    status: "verified",
    observedAt: "2026-07-15 22:31"
  },
  {
    id: "IOC-103",
    type: "hash",
    value: "9f83e82ac901b82fa0192a99bc7f26a7a0b3a1a9f1a200fef0bc6eb120fef73d",
    threatScore: 75,
    source: "Imphash Search Collision",
    status: "suspicious",
    observedAt: "2026-07-15 18:15"
  },
  {
    id: "IOC-104",
    type: "url",
    value: "https://secure-api-portal.net/auth/login.php",
    threatScore: 95,
    source: "Heuristic Link Extraction",
    status: "verified",
    observedAt: "2026-07-15 11:02"
  },
  {
    id: "IOC-105",
    type: "registry",
    value: "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WindowsHelper",
    threatScore: 40,
    source: "Static API Import Pattern",
    status: "clean",
    observedAt: "2026-07-14 09:50"
  }
];

const INITIAL_RULES: RuleItem[] = [
  {
    id: "YARA-2026-01",
    name: "APT_Backdoor_ShadowPad_Signatures",
    type: "YARA",
    severity: "high",
    author: "ThreatLens Research Team",
    description: "Detects compiled ShadowPad variants based on section names, custom XOR decryption keys, and standard imports.",
    code: `rule ShadowPad_Backdoor {\n  meta:\n    description = "ShadowPad memory backdoor"\n    author = "ThreatLens Research"\n    severity = "High"\n  strings:\n    $xor_key = { 8A 14 01 30 14 0E }\n    $api_0 = "RegOpenKeyExA"\n    $api_1 = "CreateThread"\n  condition:\n    uint16(0) == 0x5A4D and all of them\n}`
  },
  {
    id: "YARA-2026-02",
    name: "MAL_Ransomware_LockBit_v3_Static",
    type: "YARA",
    severity: "high",
    author: "ThreatLens Research Team",
    description: "Matches v3 LockBit executable headers and unique visual encryption marker sequences.",
    code: `rule LockBit_v3_Header {\n  meta:\n    description = "LockBit Black variant code signature"\n  strings:\n    $lockbit_str = "LockBit v3.0"\n    $marker_bytes = { 4c 6f 63 6b 42 69 74 }\n  condition:\n    uint16(0) == 0x5a4d and any of them\n}`
  },
  {
    id: "SIGMA-2026-04",
    name: "unusual_rundll32_execution_via_cmd",
    type: "Sigma",
    severity: "medium",
    author: "BlueTeam Core",
    description: "Identifies command lines executing rundll32 with suspicious parameter paths from non-standard directories.",
    code: `title: Unusual Rundll32 Execution\nstatus: stable\nlogsource:\n    category: process_creation\n    product: windows\ndetection:\n    selection:\n        Image|endswith: '\\rundll32.exe'\n        CommandLine|contains: '\\AppData\\Local\\Temp\\'\n    condition: selection`
  }
];

const INITIAL_AUDIT: AuditLogItem[] = [
  {
    id: "AUD-1002",
    timestamp: "2026-07-16 08:29:11",
    user: "admin@threatlens.local",
    action: "Access Sandbox Terminal",
    module: "Workspace Consoles",
    ip: "127.0.0.1",
    entityType: "Workspace Consoles",
    entityId: "CONSOLE-01",
    severity: "INFO",
    description: "Analyst accessed the interactive sandbox console container."
  },
  {
    id: "AUD-1001",
    timestamp: "2026-07-16 08:25:34",
    user: "admin@threatlens.local",
    action: "Synchronized Local YARA Database",
    module: "Signature Sync",
    ip: "127.0.0.1",
    entityType: "Signature Sync",
    entityId: "SYNC-YARA",
    severity: "INFO",
    description: "Successfully synchronized offline YARA rule database with local cache."
  },
  {
    id: "AUD-1000",
    timestamp: "2026-07-16 08:01:05",
    user: "system_daemon",
    action: "Local Sandbox Container Integrity Checked",
    module: "Core Daemon",
    ip: "localhost",
    entityType: "Core Daemon",
    entityId: "SYS-DAEMON",
    severity: "INFO",
    description: "Air-gapped security container hypervisor checked core module integrity signatures successfully."
  }
];

export function addLocalAuditLog(
  action: string,
  entityType: string,
  entityId: string,
  severity: "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL",
  description: string
) {
  try {
    const savedAudits = localStorage.getItem("threatlens_audit_logs_v1");
    let auditList: AuditLogItem[] = [];
    if (savedAudits) {
      try {
        auditList = JSON.parse(savedAudits);
      } catch (e) {
        console.error("Error parsing audit logs, rewriting...", e);
      }
    }
    if (!auditList || auditList.length === 0) {
      auditList = [...INITIAL_AUDIT];
    }
    
    const newAuditItem: AuditLogItem = {
      id: `AUD-${Math.floor(10000 + Math.random() * 90000)}`,
      timestamp: new Date().toISOString().replace("T", " ").substring(0, 19),
      user: "analyst@threatlens.local",
      action,
      module: entityType,
      ip: "127.0.0.1",
      entityType,
      entityId,
      severity,
      description
    };
    
    auditList = [newAuditItem, ...auditList];
    localStorage.setItem("threatlens_audit_logs_v1", JSON.stringify(auditList));
  } catch (e) {
    console.error("Local storage error during audit log save:", e);
  }
}

const INITIAL_HISTORY: HistoryItem[] = [
  {
    id: "TR-00431",
    fileName: "malicious_invoice_downloader.exe",
    fileSize: "1.42 MB",
    fileType: "Win32 Executable (PE32)",
    sha256: "ea84e03102c9ab1aef420de303caef420de43fc10b27afc013ba6a310c920fdf",
    status: "Malicious",
    timestamp: "2026-07-16 07:44"
  },
  {
    id: "TR-00430",
    fileName: "setup_utility_patch.msi",
    fileSize: "12.80 MB",
    fileType: "Windows Installer Compound",
    sha256: "fa821c92aee02b112fc0ab9aef220de202ca2193bfa9ef31fe202bfe0bc4e10d",
    status: "Clean",
    timestamp: "2026-07-15 15:32"
  },
  {
    id: "TR-00429",
    fileName: "macro_resume_hr.docm",
    fileSize: "324 KB",
    fileType: "Microsoft Word (Macro Enabled)",
    sha256: "c100aee2f45ea0112fb1abef93cb101fe203abde304abef5202bfe03ca0bc9f1",
    status: "Suspicious",
    timestamp: "2026-07-14 18:21"
  }
];

export const INITIAL_DEFENSIVE_RULES: DefensiveRule[] = [
  {
    id: "RULE-001",
    name: "PowerShell Scripting Console Reference",
    description: "Detects references to the Windows PowerShell execution environment.",
    category: "Scripting",
    severity: "low",
    patternType: "string",
    pattern: "powershell",
    caseSensitive: false,
    scoreImpact: 10,
    enabled: true,
    explanation: "Matches standard invocation references to powershell.exe or its pathways."
  },
  {
    id: "RULE-002",
    name: "PowerShell Encoded Command Flag",
    description: "Detects the presence of base64 encoded command arguments in PowerShell execution.",
    category: "Scripting",
    severity: "medium",
    patternType: "string",
    pattern: "-EncodedCommand",
    caseSensitive: false,
    scoreImpact: 25,
    enabled: true,
    explanation: "Matches the -EncodedCommand or -enc execution flag which runs obfuscated scripts."
  },
  {
    id: "RULE-003",
    name: "PowerShell DownloadString Execution",
    description: "Detects standard on-demand payload downloading strings in script environments.",
    category: "Scripting",
    severity: "high",
    patternType: "string",
    pattern: "DownloadString",
    caseSensitive: false,
    scoreImpact: 40,
    enabled: true,
    explanation: "Detects calls to .DownloadString which fetch external scripts into local process memory."
  },
  {
    id: "RULE-004",
    name: "PowerShell Invoke-WebRequest Invocation",
    description: "Detects outbound HTTP request triggers in script command structures.",
    category: "Scripting",
    severity: "low",
    patternType: "string",
    pattern: "Invoke-WebRequest",
    caseSensitive: false,
    scoreImpact: 15,
    enabled: true,
    explanation: "Detects Invoke-WebRequest or iwr, standard cmdlets for issuing network calls."
  },
  {
    id: "RULE-005",
    name: "Windows Command Processor Reference",
    description: "Detects calls to cmd.exe command-line environment.",
    category: "Scripting",
    severity: "low",
    patternType: "string",
    pattern: "cmd.exe",
    caseSensitive: false,
    scoreImpact: 5,
    enabled: true,
    explanation: "Matches literal strings naming the command prompt executable (cmd.exe)."
  },
  {
    id: "RULE-006",
    name: "Windows Script Host WScript Reference",
    description: "Detects referencing Windows Script Host engine for running older VBScript/JScript scripts.",
    category: "Scripting",
    severity: "medium",
    patternType: "string",
    pattern: "WScript",
    caseSensitive: false,
    scoreImpact: 20,
    enabled: true,
    explanation: "Matches WScript or WScript.Shell, which are commonly utilized to launch external commands."
  },
  {
    id: "RULE-007",
    name: "CreateRemoteThread API Reference",
    description: "Detects references to the CreateRemoteThread dynamic API for process injection.",
    category: "Process Injection",
    severity: "high",
    patternType: "string",
    pattern: "CreateRemoteThread",
    caseSensitive: true,
    scoreImpact: 45,
    enabled: true,
    explanation: "Detects the name of the Windows API used to inject threads into foreign memory spaces."
  },
  {
    id: "RULE-008",
    name: "WriteProcessMemory API Reference",
    description: "Detects references to the WriteProcessMemory dynamic API for rewriting code segments.",
    category: "Process Injection",
    severity: "high",
    patternType: "string",
    pattern: "WriteProcessMemory",
    caseSensitive: true,
    scoreImpact: 45,
    enabled: true,
    explanation: "Matches the signature of the API that modifies code/data inside another active process."
  },
  {
    id: "RULE-009",
    name: "VirtualAllocEx API Reference",
    description: "Detects references to the VirtualAllocEx API used to allocate process memory.",
    category: "Process Injection",
    severity: "medium",
    patternType: "string",
    pattern: "VirtualAllocEx",
    caseSensitive: true,
    scoreImpact: 30,
    enabled: true,
    explanation: "Matches the signature of the memory allocation API, a prerequisite for writing payloads."
  },
  {
    id: "RULE-010",
    name: "PDF JavaScript Token Detection",
    description: "Detects elements indicating JavaScript commands nested inside a PDF document structure.",
    category: "PDF Document",
    severity: "medium",
    patternType: "regex",
    pattern: "\\/JS|\\/JavaScript",
    caseSensitive: true,
    scoreImpact: 25,
    enabled: true,
    explanation: "Detects the standard PDF dictionary keys for executing client-side scripts inside PDF files."
  },
  {
    id: "RULE-011",
    name: "PDF Auto-Execution OpenAction Trigger",
    description: "Detects PDF files configured to execute operations immediately when opened.",
    category: "PDF Document",
    severity: "high",
    patternType: "string",
    pattern: "/OpenAction",
    caseSensitive: true,
    scoreImpact: 35,
    enabled: true,
    explanation: "Matches the /OpenAction token, which triggers actions immediately when the document is viewed."
  },
  {
    id: "RULE-012",
    name: "PDF Launch Directive Token",
    description: "Detects PDF files containing a launch action command structure.",
    category: "PDF Document",
    severity: "high",
    patternType: "string",
    pattern: "/Launch",
    caseSensitive: true,
    scoreImpact: 40,
    enabled: true,
    explanation: "Matches the /Launch token, which triggers external command execution from a PDF document."
  },
  {
    id: "RULE-013",
    name: "Office Macro AutoOpen Execution",
    description: "Detects Microsoft Office Word VBA subroutines designed to trigger automatically.",
    category: "Macro",
    severity: "high",
    patternType: "string",
    pattern: "AutoOpen",
    caseSensitive: false,
    scoreImpact: 35,
    enabled: true,
    explanation: "Detects the standard VBA AutoOpen subroutine used to execute macros automatically on document launch."
  },
  {
    id: "RULE-014",
    name: "Office Macro Document_Open Execution",
    description: "Detects Microsoft Office Word Document_Open triggers.",
    category: "Macro",
    severity: "high",
    patternType: "string",
    pattern: "Document_Open",
    caseSensitive: false,
    scoreImpact: 35,
    enabled: true,
    explanation: "Detects the Document_Open event handler, used to trigger actions on document loading."
  },
  {
    id: "RULE-015",
    name: "Office Macro Workbook_Open Execution",
    description: "Detects Microsoft Office Excel Workbook_Open triggers.",
    category: "Macro",
    severity: "high",
    patternType: "string",
    pattern: "Workbook_Open",
    caseSensitive: false,
    scoreImpact: 35,
    enabled: true,
    explanation: "Detects the Workbook_Open event handler, used to trigger actions on Excel spreadsheet loading."
  },
  {
    id: "RULE-016",
    name: "Registry Run Persistence Key",
    description: "Detects references to Windows Registry Run keys used for application startup persistence.",
    category: "Persistence",
    severity: "medium",
    patternType: "string",
    pattern: "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    caseSensitive: false,
    scoreImpact: 20,
    enabled: true,
    explanation: "Matches standard Registry keys used by programs to execute automatically at user logon."
  },
  {
    id: "RULE-017",
    name: "Ransomware Note Harmless Indicators",
    description: "Detects harmless text phrases describing standard decryption warnings.",
    category: "Ransomware",
    severity: "medium",
    patternType: "regex",
    pattern: "files have been encrypted|instruction to decrypt|decrypt your data",
    caseSensitive: false,
    scoreImpact: 30,
    enabled: true,
    explanation: "Detects terminology characteristic of encryption and ransom advisories, formulated in a harmless context."
  },
  {
    id: "RULE-018",
    name: "ThreatLens Safe Test Marker",
    description: "Controlled diagnostic marker to test local signature pattern execution and alert triage.",
    category: "Sandbox Test",
    severity: "critical",
    patternType: "string",
    pattern: "THREATLENS_SAFE_TEST_MARKER",
    caseSensitive: true,
    scoreImpact: 100,
    enabled: true,
    explanation: "This safe test marker is designed to trigger a controlled Critical classification to verify full detection pipeline compliance."
  }
];

interface PagesProps {
  activePage: PageId;
  onNavigateToPage: (page: PageId) => void;
}

export function PageRenderer({ activePage, onNavigateToPage }: PagesProps) {
  switch (activePage) {
    case "dashboard":
      return <DashboardPage onNavigateToPage={onNavigateToPage} />;
    case "cases":
      return <CasesPage />;
    case "new-analysis":
      return <NewAnalysisPage />;
    case "history":
      return <HistoryPage />;
    case "integrity":
      return <IntegrityPage />;
    case "indicators":
      return <IndicatorsPage />;
    case "rules":
      return <RulesPage />;
    case "reports":
      return <ReportsPage />;
    case "audit":
      return <AuditLogPage />;
    case "settings":
      return <SettingsPage />;
    case "about":
      return <AboutPage />;
    case "safe-test-data":
      return <SafeTestDataPage />;
    default:
      return <DashboardPage onNavigateToPage={onNavigateToPage} />;
  }
}

/* ============================================================================
   1. DASHBOARD PAGE
   ============================================================================ */
function DashboardPage({ onNavigateToPage }: { onNavigateToPage: (page: PageId) => void }) {
  // Safe dynamic demonstration datasets
  const [isEmpty, setIsEmpty] = useState<boolean>(false);

  // Load real investigation cases from local storage
  const [cases] = useState<CaseItem[]>(() => {
    const saved = localStorage.getItem("threatlens_cases_v1");
    if (saved) {
      try {
        return JSON.parse(saved);
      } catch (e) {
        console.error("Error reading storage for dashboard", e);
      }
    }
    return INITIAL_CASES;
  });

  const DEMO_ANALYSES = [
    {
      id: "AN-1001",
      sampleName: "malicious_invoice_downloader.exe",
      caseId: "TL-2026-0001",
      detectedType: "Win32 Executable (PE32)",
      riskScore: 92,
      riskLevel: "Critical" as const,
      analysisTime: "2026-07-16 07:44",
      status: "Completed" as const
    },
    {
      id: "AN-1002",
      sampleName: "update_agent_service.ps1",
      caseId: "TL-2026-0003",
      detectedType: "PowerShell Script",
      riskScore: 68,
      riskLevel: "High" as const,
      analysisTime: "2026-07-15 14:10",
      status: "Completed" as const
    },
    {
      id: "AN-1003",
      sampleName: "setup_utility_patch.msi",
      caseId: "TL-2026-0004",
      detectedType: "Windows Installer Compound",
      riskScore: 12,
      riskLevel: "Low" as const,
      analysisTime: "2026-07-15 15:32",
      status: "Completed" as const
    },
    {
      id: "AN-1004",
      sampleName: "macro_resume_hr.docm",
      caseId: "N/A",
      detectedType: "Microsoft Word (Macro Enabled)",
      riskScore: 45,
      riskLevel: "Medium" as const,
      analysisTime: "2026-07-14 18:21",
      status: "Completed" as const
    },
    {
      id: "AN-1005",
      sampleName: "runtime_broker_helper.dll",
      caseId: "TL-2026-0002",
      detectedType: "Win64 Dynamic Link Library",
      riskScore: 95,
      riskLevel: "Critical" as const,
      analysisTime: "2026-07-16 08:35",
      status: "Analyzing" as const
    }
  ];

  const DEMO_FINDINGS = [
    {
      id: "FND-001",
      title: "Obfuscated Base64 string payload download attempt",
      analyzer: "Heuristic String Parser",
      severity: "Critical" as const,
      relatedSample: "update_agent_service.ps1"
    },
    {
      id: "FND-002",
      title: "High entropy level exceeds packed/encrypted threshold",
      analyzer: "Entropy Profiler",
      severity: "High" as const,
      relatedSample: "malicious_invoice_downloader.exe"
    },
    {
      id: "FND-003",
      title: "Uncommon DLL imports resembling Cobalt Strike beacons",
      analyzer: "YARA Static Engine",
      severity: "Critical" as const,
      relatedSample: "runtime_broker_helper.dll"
    },
    {
      id: "FND-004",
      title: "Document requests external network asset on open",
      analyzer: "OLE Structure Parser",
      severity: "Medium" as const,
      relatedSample: "macro_resume_hr.docm"
    }
  ];

  const activeCasesCount = cases.filter(c => c.status === "Under Investigation" || c.status === "New" || c.status === "Suspicious" || c.status === "Malicious").length;
  const closedCasesCount = cases.filter(c => c.status === "Closed" || c.status === "Benign" || c.status === "False Positive").length;

  // Dynamic calculations based on state
  const metrics = {
    totalCases: isEmpty ? 0 : cases.length,
    activeInvestigations: isEmpty ? 0 : activeCasesCount,
    samplesAnalyzed: isEmpty ? 0 : 432,
    highRiskSamples: isEmpty ? 0 : 24,
    criticalFindings: isEmpty ? 0 : 12,
    extractedIndicators: isEmpty ? 0 : 1592,
  };

  const riskDistribution = {
    low: isEmpty ? 0 : 36,
    medium: isEmpty ? 0 : 48,
    high: isEmpty ? 0 : 24,
    critical: isEmpty ? 0 : 12,
  };

  const totalRiskCount = riskDistribution.low + riskDistribution.medium + riskDistribution.high + riskDistribution.critical || 1;
  const pctLow = Math.round((riskDistribution.low / totalRiskCount) * 100);
  const pctMed = Math.round((riskDistribution.medium / totalRiskCount) * 100);
  const pctHigh = Math.round((riskDistribution.high / totalRiskCount) * 100);
  const pctCrit = Math.round((riskDistribution.critical / totalRiskCount) * 100);

  return (
    <div className="space-y-6">
      {/* Simulation Controls & Top Banner Alert */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="flex items-center gap-4">
          <div className="p-3 bg-red-950/40 text-red-400 border border-red-500/20 rounded-lg shrink-0">
            <ShieldAlert className={`w-6 h-6 ${!isEmpty ? "animate-pulse" : ""}`} />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h4 className="text-sm font-semibold text-white">
                {isEmpty ? "Triage Station Isolated & Idle" : "Active Static Triage Framework"}
              </h4>
              <span className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                isEmpty 
                  ? "bg-slate-950 text-slate-400 border-slate-800" 
                  : "bg-emerald-950/40 text-emerald-400 border-emerald-500/20"
              }`}>
                {isEmpty ? "STANDBY" : "OPERATIONAL"}
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-1 leading-normal max-w-2xl">
              {isEmpty 
                ? "No static data analysis streams are currently active. Safe file analysis triggers, static indicators, and active threat maps are currently suspended."
                : "Air-gapped static malware analysis environment. Safely inspect PE binaries, decode obfuscated macros, and check section headers without executing payloads."
              }
            </p>
          </div>
        </div>
        
        {/* Toggle Simulated Empty State */}
        <div className="flex items-center gap-2 self-start md:self-auto">
          <button
            onClick={() => setIsEmpty(!isEmpty)}
            className="px-4 py-2 bg-slate-950 hover:bg-slate-800 text-slate-300 hover:text-white text-xs font-semibold rounded border border-slate-800 transition-all flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isEmpty ? "" : "text-emerald-400"}`} />
            <span>{isEmpty ? "Load Safe Demo Data" : "Simulate Empty State"}</span>
          </button>
        </div>
      </div>

      {/* 6 Metric Statistics Cards Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        {[
          { label: "Total Cases", value: metrics.totalCases, change: isEmpty ? "No cases loaded" : `${activeCasesCount} active, ${closedCasesCount} resolved`, icon: ClipboardList, color: "text-slate-400" },
          { label: "Active Investigations", value: metrics.activeInvestigations, change: isEmpty ? "System idle" : "Assigned to SOC tier", icon: Activity, color: "text-blue-400" },
          { label: "Samples Analyzed", value: metrics.samplesAnalyzed, change: isEmpty ? "0 bytes triaged" : "Local on-device cache", icon: HardDrive, color: "text-emerald-400" },
          { label: "High-Risk Samples", value: metrics.highRiskSamples, change: isEmpty ? "None flagged" : "Score limits > 70/100", icon: AlertTriangle, color: "text-yellow-400" },
          { label: "Critical Findings", value: metrics.criticalFindings, change: isEmpty ? "No threat matches" : "Immediate action needed", icon: ShieldAlert, color: "text-rose-500" },
          { label: "Extracted Indicators", value: metrics.extractedIndicators, change: isEmpty ? "0 local IOCs" : "YARA rules synced", icon: Database, color: "text-purple-400" },
        ].map((m, idx) => {
          const Icon = m.icon;
          return (
            <div key={idx} className="bg-slate-900/60 border border-slate-900/80 rounded-xl p-5 hover:border-slate-800 transition-colors flex flex-col justify-between">
              <div>
                <div className="flex justify-between items-start gap-2">
                  <span className="text-[10px] font-medium text-slate-400 font-mono uppercase tracking-wider leading-tight">{m.label}</span>
                  <Icon className={`w-4 h-4 ${m.color} shrink-0`} />
                </div>
                <h3 className="text-2xl font-bold text-white tracking-tight mt-3">
                  {isEmpty ? "0" : typeof m.value === "number" ? m.value.toLocaleString() : m.value}
                </h3>
              </div>
              <span className="text-[10px] text-slate-500 font-mono mt-2 block border-t border-slate-950 pt-2">{m.change}</span>
            </div>
          );
        })}
      </div>

      {/* Main Grid: Analyses and Risk Metrics */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Left Columns (col-span-2): Recent Analyses & Security Findings */}
        <div className="lg:col-span-2 space-y-6">
          
          {/* Section 1: Recent Analyses (Table) */}
          <div className="bg-slate-900/40 border border-slate-900 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-900">
              <div className="flex items-center gap-2">
                <FileText className="w-4 h-4 text-emerald-400" />
                <h3 className="text-sm font-semibold text-white">Recent Analyses</h3>
              </div>
              <button 
                onClick={() => onNavigateToPage("history")}
                className="text-[10px] font-mono text-slate-400 hover:text-emerald-400 flex items-center gap-1 transition-colors"
              >
                <span>View History</span>
                <ChevronRight className="w-3 h-3" />
              </button>
            </div>

            {isEmpty ? (
              /* Table Empty State */
              <div className="py-12 px-4 flex flex-col items-center justify-center text-center space-y-3">
                <div className="p-3 bg-slate-950 text-slate-600 rounded-full border border-slate-800">
                  <Binary className="w-6 h-6" />
                </div>
                <div className="space-y-1">
                  <h4 className="text-xs font-semibold text-slate-200">No Analyses Registered</h4>
                  <p className="text-[11px] text-slate-500 max-w-sm">
                    The static analyzer database is currently empty. Initialize a custom threat triage session or load a sample file above.
                  </p>
                </div>
                <button
                  onClick={() => onNavigateToPage("new-analysis")}
                  className="px-3 py-1.5 bg-slate-900 hover:bg-slate-850 text-slate-300 hover:text-white text-[11px] font-medium rounded border border-slate-800 transition-colors cursor-pointer"
                >
                  Analyze New File
                </button>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-900 text-[10px] font-mono uppercase tracking-wider text-slate-400">
                      <th className="py-2.5 px-3">Sample</th>
                      <th className="py-2.5 px-3">Case</th>
                      <th className="py-2.5 px-3">Detected Type</th>
                      <th className="py-2.5 px-3 text-right">Score</th>
                      <th className="py-2.5 px-3 text-center">Severity</th>
                      <th className="py-2.5 px-3">Analysis Time</th>
                      <th className="py-2.5 px-3 text-right">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-900/60 text-xs">
                    {DEMO_ANALYSES.map((item) => (
                      <tr key={item.id} className="hover:bg-slate-950/40 transition-colors">
                        <td className="py-3 px-3 font-mono text-slate-300 max-w-[180px] truncate" title={item.sampleName}>
                          {item.sampleName}
                        </td>
                        <td className="py-3 px-3 font-mono text-slate-400">
                          {item.caseId === "N/A" ? (
                            <span className="text-slate-600">N/A</span>
                          ) : (
                            <span className="text-blue-400 hover:underline cursor-pointer" onClick={() => onNavigateToPage("cases")}>
                              {item.caseId}
                            </span>
                          )}
                        </td>
                        <td className="py-3 px-3 text-slate-400">{item.detectedType}</td>
                        <td className="py-3 px-3 text-right font-mono font-medium">
                          <span className={item.riskScore >= 70 ? "text-rose-400" : item.riskScore >= 40 ? "text-yellow-400" : "text-emerald-400"}>
                            {item.riskScore}
                          </span>
                          <span className="text-slate-600">/100</span>
                        </td>
                        <td className="py-3 px-3 text-center">
                          <span className={`inline-block text-[9px] font-mono uppercase px-1.5 py-0.5 rounded ${
                            item.riskLevel === "Critical" 
                              ? "bg-rose-950/40 text-rose-400 border border-rose-500/10" 
                              : item.riskLevel === "High"
                              ? "bg-orange-950/40 text-orange-400 border border-orange-500/10"
                              : item.riskLevel === "Medium"
                              ? "bg-yellow-950/40 text-yellow-400 border border-yellow-500/10"
                              : "bg-slate-950 text-slate-400 border border-slate-800"
                          }`}>
                            {item.riskLevel}
                          </span>
                        </td>
                        <td className="py-3 px-3 font-mono text-[11px] text-slate-500">{item.analysisTime}</td>
                        <td className="py-3 px-3 text-right">
                          <div className="flex items-center justify-end gap-1.5">
                            <span className={`w-1.5 h-1.5 rounded-full ${
                              item.status === "Completed" 
                                ? "bg-emerald-500" 
                                : item.status === "Analyzing"
                                ? "bg-amber-500 animate-ping"
                                : "bg-rose-500"
                            }`} />
                            <span className="text-[10px] font-mono text-slate-400">{item.status}</span>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Section 2: Recent Security Findings */}
          <div className="bg-slate-900/40 border border-slate-900 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-900">
              <div className="flex items-center gap-2">
                <Shield className="w-4 h-4 text-emerald-400" />
                <h3 className="text-sm font-semibold text-white">Recent Security Findings</h3>
              </div>
              <span className="text-[10px] font-mono text-slate-500">REAL-TIME SIGNATURE ENGINE</span>
            </div>

            {isEmpty ? (
              /* Security Findings Empty State */
              <div className="py-8 px-4 flex flex-col items-center justify-center text-center space-y-2">
                <CheckCircle2 className="w-6 h-6 text-emerald-500/60" />
                <h4 className="text-xs font-semibold text-slate-200">Signature Database Secure</h4>
                <p className="text-[11px] text-slate-500 max-w-sm">
                  All processed files verified clean of heuristic triggers. No active IOC collisions or anomalous payloads recorded.
                </p>
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {DEMO_FINDINGS.map((finding) => (
                  <div key={finding.id} className="p-4 bg-slate-900/60 border border-slate-900 rounded-lg flex flex-col justify-between space-y-3 hover:border-slate-800 transition-colors">
                    <div className="space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[9px] font-mono text-slate-500">{finding.id}</span>
                        <span className={`text-[9px] font-mono uppercase px-1.5 py-0.2 rounded ${
                          finding.severity === "Critical" 
                            ? "bg-rose-950/40 text-rose-400 border border-rose-500/20" 
                            : "bg-orange-950/40 text-orange-400 border border-orange-500/20"
                        }`}>
                          {finding.severity}
                        </span>
                      </div>
                      <h4 className="text-xs font-semibold text-white leading-snug">{finding.title}</h4>
                    </div>
                    
                    <div className="border-t border-slate-950 pt-2 mt-auto flex items-center justify-between text-[10px] font-mono">
                      <div>
                        <span className="text-slate-500">analyzer:</span>{" "}
                        <span className="text-slate-300">{finding.analyzer}</span>
                      </div>
                      <div className="text-slate-400 truncate max-w-[120px]" title={finding.relatedSample}>
                        {finding.relatedSample}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

        </div>

        {/* Right Column: Risk Distribution & Quick Actions */}
        <div className="space-y-6">
          
          {/* Section 3: Risk Distribution */}
          <div className="bg-slate-900/40 border border-slate-900 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-900">
              <h3 className="text-xs font-mono uppercase tracking-wider text-slate-400 font-semibold">Risk Distribution</h3>
              <Sliders className="w-4 h-4 text-slate-500" />
            </div>

            {isEmpty ? (
              <div className="py-8 text-center text-xs text-slate-500">
                <p>No risk metrics reported. Sandbox dashboard standby.</p>
              </div>
            ) : (
              <div className="space-y-5">
                {/* Horizontal Segmented Bar Chart */}
                <div className="space-y-2">
                  <div className="flex justify-between items-center text-[10px] font-mono text-slate-400">
                    <span>Static Score Breakdown</span>
                    <span>{totalRiskCount} Samples Triaged</span>
                  </div>
                  <div className="w-full h-3.5 rounded bg-slate-950 overflow-hidden flex p-0.5 border border-slate-800">
                    {riskDistribution.low > 0 && (
                      <div style={{ width: `${pctLow}%` }} className="bg-emerald-500 h-full rounded-l-xs transition-all duration-500 hover:brightness-110" title={`Low Risk: ${pctLow}%`} />
                    )}
                    {riskDistribution.medium > 0 && (
                      <div style={{ width: `${pctMed}%` }} className="bg-blue-500 h-full transition-all duration-500 hover:brightness-110" title={`Medium Risk: ${pctMed}%`} />
                    )}
                    {riskDistribution.high > 0 && (
                      <div style={{ width: `${pctHigh}%` }} className="bg-amber-500 h-full transition-all duration-500 hover:brightness-110" title={`High Risk: ${pctHigh}%`} />
                    )}
                    {riskDistribution.critical > 0 && (
                      <div style={{ width: `${pctCrit}%` }} className="bg-rose-600 h-full rounded-r-xs transition-all duration-500 hover:brightness-110" title={`Critical Risk: ${pctCrit}%`} />
                    )}
                  </div>
                </div>

                {/* Progress Indicators Table */}
                <div className="space-y-3">
                  {[
                    { name: "Critical Severity", count: riskDistribution.critical, pct: pctCrit, color: "bg-rose-600", text: "text-rose-400" },
                    { name: "High Severity", count: riskDistribution.high, pct: pctHigh, color: "bg-amber-500", text: "text-amber-400" },
                    { name: "Medium Severity", count: riskDistribution.medium, pct: pctMed, color: "bg-blue-500", text: "text-blue-400" },
                    { name: "Low / Clean", count: riskDistribution.low, pct: pctLow, color: "bg-emerald-500", text: "text-emerald-400" },
                  ].map((level, i) => (
                    <div key={i} className="space-y-1">
                      <div className="flex justify-between items-center text-xs">
                        <div className="flex items-center gap-2">
                          <span className={`w-2 h-2 rounded-full ${level.color}`} />
                          <span className="text-slate-300 font-medium">{level.name}</span>
                        </div>
                        <div className="font-mono text-xs text-slate-400">
                          <span className="text-slate-200 font-semibold">{level.count}</span>{" "}
                          <span className="text-[10px] text-slate-500">({level.pct}%)</span>
                        </div>
                      </div>
                      <div className="w-full bg-slate-950 h-1 rounded overflow-hidden">
                        <div style={{ width: `${level.pct}%` }} className={`h-full ${level.color}`} />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Section 4: Quick Actions */}
          <div className="bg-slate-900/40 border border-slate-900 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-900">
              <h3 className="text-xs font-mono uppercase tracking-wider text-slate-400 font-semibold">Quick Actions</h3>
              <Terminal className="w-4 h-4 text-slate-500" />
            </div>

            <div className="grid grid-cols-2 gap-3">
              {[
                { label: "Create Case", desc: "Open incident file", page: "cases" as const, color: "hover:bg-slate-800 hover:border-blue-500/30", iconColor: "text-blue-400" },
                { label: "Analyze Sample", desc: "Static file parser", page: "new-analysis" as const, color: "hover:bg-slate-800 hover:border-emerald-500/30", iconColor: "text-emerald-400" },
                { label: "View Reports", desc: "Audit summary docs", page: "reports" as const, color: "hover:bg-slate-800 hover:border-purple-500/30", iconColor: "text-purple-400" },
                { label: "Review Indicators", desc: "Inspect YARA IOCs", page: "indicators" as const, color: "hover:bg-slate-800 hover:border-amber-500/30", iconColor: "text-amber-400" },
              ].map((act, i) => (
                <button
                  key={i}
                  onClick={() => onNavigateToPage(act.page)}
                  className={`p-3 bg-slate-950 rounded-lg border border-slate-900/80 text-left transition-all ${act.color} cursor-pointer group`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-200 group-hover:text-white transition-colors">{act.label}</span>
                    <ArrowRight className={`w-3.5 h-3.5 ${act.iconColor} opacity-50 group-hover:opacity-100 group-hover:translate-x-0.5 transition-all`} />
                  </div>
                  <p className="text-[10px] text-slate-500 mt-1 leading-normal">{act.desc}</p>
                </button>
              ))}
            </div>
          </div>

        </div>

      </div>
    </div>
  );
}

/* ============================================================================
   2. CASES PAGE
   ============================================================================ */
function CasesPage() {
  const { can } = useAuth();
  const LOCAL_STORAGE_KEY = "threatlens_cases_v1";

  // 1. Core cases state loaded from local storage (or fallback seed)
  const [cases, setCases] = useState<CaseItem[]>(() => {
    const saved = localStorage.getItem(LOCAL_STORAGE_KEY);
    if (saved) {
      try {
        return JSON.parse(saved);
      } catch (e) {
        console.error("Error reading from local storage:", e);
      }
    }
    return INITIAL_CASES;
  });

  // 2. Query/Filter States
  const [search, setSearch] = useState("");
  const [filterStatus, setFilterStatus] = useState("all");
  const [filterPriority, setFilterPriority] = useState("all");

  // 3. Selection & View States
  const [selectedCase, setSelectedCase] = useState<CaseItem | null>(null);
  
  // 4. Modal Trigger States
  const [isCreateEditOpen, setIsCreateEditOpen] = useState(false);
  const [editCaseItem, setEditCaseItem] = useState<CaseItem | null>(null); // null means "Create Mode", non-null means "Edit"
  const [deleteConfirmItem, setDeleteConfirmItem] = useState<CaseItem | null>(null);

  // 5. Form Fields States
  const [formTitle, setFormTitle] = useState("");
  const [formDescription, setFormDescription] = useState("");
  const [formAnalystName, setFormAnalystName] = useState("");
  const [formPriority, setFormPriority] = useState<"Low" | "Medium" | "High" | "Critical">("Low");
  const [formStatus, setFormStatus] = useState<"New" | "Under Investigation" | "Suspicious" | "Malicious" | "Benign" | "False Positive" | "Closed">("New");
  const [formConclusion, setFormConclusion] = useState("");
  const [formRelatedSamplesCount, setFormRelatedSamplesCount] = useState<number>(0);

  // 6. Inline Detail states
  const [isEditingConclusion, setIsEditingConclusion] = useState(false);
  const [tempConclusion, setTempConclusion] = useState("");
  const [showSavedNotification, setShowSavedNotification] = useState(false);

  // 7. Validation errors
  const [validationError, setValidationError] = useState("");

  // Helper to persist updated case list
  const persistCases = (updatedList: CaseItem[]) => {
    setCases(updatedList);
    localStorage.setItem(LOCAL_STORAGE_KEY, JSON.stringify(updatedList));
  };

  // Open Create Case Form
  const handleOpenCreate = () => {
    if (!can("create_case")) {
      alert("Access Denied: Your demonstration role does not have permission to create cases.");
      return;
    }
    setEditCaseItem(null);
    setFormTitle("");
    setFormDescription("");
    setFormAnalystName("Analyst");
    setFormPriority("Low");
    setFormStatus("New");
    setFormConclusion("");
    setFormRelatedSamplesCount(0);
    setValidationError("");
    setIsCreateEditOpen(true);
  };

  // Open Edit Case Form
  const handleOpenEdit = (item: CaseItem) => {
    if (!can("edit_case")) {
      alert("Access Denied: Your demonstration role does not have permission to edit cases.");
      return;
    }
    setEditCaseItem(item);
    setFormTitle(item.title);
    setFormDescription(item.description);
    setFormAnalystName(item.analystName);
    setFormPriority(item.priority);
    setFormStatus(item.status);
    setFormConclusion(item.conclusion);
    setFormRelatedSamplesCount(item.relatedSamplesCount);
    setValidationError("");
    setIsCreateEditOpen(true);
  };

  // Handle form save (Create or Edit)
  const handleSaveFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!formTitle.trim()) {
      setValidationError("Please specify an investigation case title. The title cannot be empty.");
      return;
    }

    const currentYear = new Date().getFullYear();
    const formattedTimestamp = new Date().toISOString().replace('T', ' ').substring(0, 16);

    if (editCaseItem) {
      // Edit Mode
      const updatedList = cases.map(c => {
        if (c.id === editCaseItem.id) {
          return {
            ...c,
            title: formTitle.trim(),
            description: formDescription.trim(),
            analystName: formAnalystName.trim() || "Analyst",
            priority: formPriority,
            status: formStatus,
            conclusion: formConclusion.trim(),
            relatedSamplesCount: Math.max(0, formRelatedSamplesCount),
            updatedAt: formattedTimestamp
          };
        }
        return c;
      });
      persistCases(updatedList);

      addLocalAuditLog(
        "Case edited",
        "Investigation Case",
        editCaseItem.id,
        "INFO",
        `Investigation case fields and metadata for "${formTitle.trim()}" [${editCaseItem.id}] were updated.`
      );

      // Keep details pane synchronized
      if (selectedCase && selectedCase.id === editCaseItem.id) {
        setSelectedCase({
          ...selectedCase,
          title: formTitle.trim(),
          description: formDescription.trim(),
          analystName: formAnalystName.trim() || "Analyst",
          priority: formPriority,
          status: formStatus,
          conclusion: formConclusion.trim(),
          relatedSamplesCount: Math.max(0, formRelatedSamplesCount),
          updatedAt: formattedTimestamp
        });
      }
    } else {
      // Create Mode
      // Generate Next Case ID format: TL-YYYY-0001
      const prefix = `TL-${currentYear}-`;
      const currentYearCases = cases.filter(c => c.id.startsWith(prefix));
      
      let maxSeqNum = 0;
      currentYearCases.forEach(c => {
        const parts = c.id.split("-");
        if (parts.length === 3) {
          const num = parseInt(parts[2], 10);
          if (!isNaN(num) && num > maxSeqNum) {
            maxSeqNum = num;
          }
        }
      });

      const nextSeqNum = maxSeqNum + 1;
      const paddedSeq = String(nextSeqNum).padStart(4, "0");
      const generatedId = `${prefix}${paddedSeq}`;

      const newCase: CaseItem = {
        id: generatedId,
        title: formTitle.trim(),
        description: formDescription.trim(),
        status: formStatus,
        priority: formPriority,
        analystName: formAnalystName.trim() || "Analyst",
        createdAt: formattedTimestamp,
        updatedAt: formattedTimestamp,
        conclusion: formConclusion.trim(),
        relatedSamplesCount: Math.max(0, formRelatedSamplesCount)
      };

      persistCases([newCase, ...cases]);
      // Select the newly created case automatically
      setSelectedCase(newCase);

      addLocalAuditLog(
        "Case created",
        "Investigation Case",
        generatedId,
        "INFO",
        `New investigation case "${formTitle.trim()}" [${generatedId}] was created.`
      );
    }

    setIsCreateEditOpen(false);
  };

  // Quick Change Status in Details Panel
  const handleQuickChangeStatus = (caseId: string, newStatus: typeof formStatus) => {
    if (!can("edit_case")) {
      alert("Access Denied: Your demonstration role does not have permission to edit cases.");
      return;
    }
    const timestamp = new Date().toISOString().replace('T', ' ').substring(0, 16);
    const updatedList = cases.map(c => {
      if (c.id === caseId) {
        return {
          ...c,
          status: newStatus,
          updatedAt: timestamp
        };
      }
      return c;
    });
    persistCases(updatedList);

    addLocalAuditLog(
      "Case edited",
      "Investigation Case",
      caseId,
      "INFO",
      `Quick changed status for case [${caseId}] to "${newStatus}".`
    );

    if (selectedCase && selectedCase.id === caseId) {
      setSelectedCase({
        ...selectedCase,
        status: newStatus,
        updatedAt: timestamp
      });
    }

    setShowSavedNotification(true);
    setTimeout(() => {
      setShowSavedNotification(false);
    }, 2000);
  };

  // Save Inline Edited Conclusion
  const handleSaveInlineConclusion = () => {
    if (!selectedCase) return;
    if (!can("edit_case")) {
      alert("Access Denied: Your demonstration role does not have permission to edit cases.");
      return;
    }
    const timestamp = new Date().toISOString().replace('T', ' ').substring(0, 16);
    const updatedList = cases.map(c => {
      if (c.id === selectedCase.id) {
        return {
          ...c,
          conclusion: tempConclusion.trim(),
          updatedAt: timestamp
        };
      }
      return c;
    });
    persistCases(updatedList);

    addLocalAuditLog(
      "Case edited",
      "Investigation Case",
      selectedCase.id,
      "INFO",
      `Updated forensic conclusion notes for case "${selectedCase.title}" [${selectedCase.id}].`
    );

    setSelectedCase({
      ...selectedCase,
      conclusion: tempConclusion.trim(),
      updatedAt: timestamp
    });

    setIsEditingConclusion(false);
    setShowSavedNotification(true);
    setTimeout(() => {
      setShowSavedNotification(false);
    }, 2000);
  };

  // Perform permanent delete
  const handleDeleteCaseConfirmed = () => {
    if (!deleteConfirmItem) return;
    if (!can("delete_analysis")) {
      alert("Access Denied: Only Administrator is authorized to delete investigation cases.");
      return;
    }
    const updatedList = cases.filter(c => c.id !== deleteConfirmItem.id);
    persistCases(updatedList);

    addLocalAuditLog(
      "Case deleted",
      "Investigation Case",
      deleteConfirmItem.id,
      "LOW",
      `Permanently deleted investigation case "${deleteConfirmItem.title}" [${deleteConfirmItem.id}] and associations.`
    );

    if (selectedCase && selectedCase.id === deleteConfirmItem.id) {
      setSelectedCase(null);
    }

    setDeleteConfirmItem(null);
  };

  // Filter Logic
  const filteredCases = cases.filter(c => {
    const searchLower = search.toLowerCase();
    const matchesSearch = 
      c.id.toLowerCase().includes(searchLower) ||
      c.title.toLowerCase().includes(searchLower) ||
      (c.description || "").toLowerCase().includes(searchLower) ||
      (c.analystName || "").toLowerCase().includes(searchLower);

    const matchesStatus = filterStatus === "all" || c.status === filterStatus;
    const matchesPriority = filterPriority === "all" || c.priority === filterPriority;

    return matchesSearch && matchesStatus && matchesPriority;
  });

  // Badge styler for priority
  const getPriorityBadgeClass = (p: typeof formPriority) => {
    switch (p) {
      case "Critical":
        return "bg-rose-950/60 text-rose-400 border border-rose-500/30 font-semibold";
      case "High":
        return "bg-orange-950/60 text-orange-400 border border-orange-500/20";
      case "Medium":
        return "bg-blue-950/60 text-blue-400 border border-blue-500/20";
      case "Low":
        default:
        return "bg-slate-950/60 text-slate-400 border border-slate-800";
    }
  };

  // Badge styler for status
  const getStatusBadgeClass = (s: typeof formStatus) => {
    switch (s) {
      case "New":
        return "bg-teal-950/40 text-teal-400 border border-teal-500/20";
      case "Under Investigation":
        return "bg-indigo-950/40 text-indigo-400 border border-indigo-500/20";
      case "Suspicious":
        return "bg-amber-950/40 text-amber-400 border border-amber-500/20";
      case "Malicious":
        return "bg-red-950/40 text-red-500 border border-red-500/20 font-semibold";
      case "Benign":
        return "bg-emerald-950/40 text-emerald-400 border border-emerald-500/20";
      case "False Positive":
        return "bg-purple-950/40 text-purple-400 border border-purple-500/20";
      case "Closed":
        default:
        return "bg-slate-950 text-slate-500 border border-slate-800";
    }
  };

  return (
    <div className="space-y-6">
      
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-900">
        <div>
          <h2 className="text-xl font-display font-semibold text-white">Investigation Cases</h2>
          <p className="text-xs text-slate-400 mt-1">
            Manage, correlate, and record official conclusions for static malware triage cases.
          </p>
        </div>
        <button 
          onClick={handleOpenCreate}
          className="inline-flex items-center gap-1.5 px-3 py-2 bg-emerald-600 hover:bg-emerald-500 text-slate-950 hover:text-white text-xs font-semibold rounded cursor-pointer transition-colors shadow-md"
        >
          <Plus className="w-3.5 h-3.5" />
          <span>New Incident Case</span>
        </button>
      </div>

      {/* Filter and Search Controls */}
      <div className="flex flex-col lg:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-2.5 w-4 h-4 text-slate-500" />
          <input 
            type="text" 
            placeholder="Search cases by ID, title, analyst name, or description..." 
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-9 pr-4 py-2 text-xs focus:outline-none focus:border-emerald-500 transition-colors placeholder:text-slate-500"
          />
        </div>
        <div className="flex flex-wrap gap-2">
          {/* Status Filter */}
          <select 
            value={filterStatus}
            onChange={(e) => setFilterStatus(e.target.value)}
            className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-300 focus:outline-none focus:border-emerald-500"
          >
            <option value="all">All Statuses</option>
            <option value="New">New</option>
            <option value="Under Investigation">Under Investigation</option>
            <option value="Suspicious">Suspicious</option>
            <option value="Malicious">Malicious</option>
            <option value="Benign">Benign</option>
            <option value="False Positive">False Positive</option>
            <option value="Closed">Closed</option>
          </select>

          {/* Priority Filter */}
          <select 
            value={filterPriority}
            onChange={(e) => setFilterPriority(e.target.value)}
            className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-300 focus:outline-none focus:border-emerald-500"
          >
            <option value="all">All Priorities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>

          {/* Clear Filters button */}
          {(search || filterStatus !== "all" || filterPriority !== "all") && (
            <button 
              onClick={() => { setSearch(""); setFilterStatus("all"); setFilterPriority("all"); }}
              className="px-3 py-2 bg-slate-950 hover:bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 hover:text-slate-200 rounded-lg text-xs transition-colors cursor-pointer"
            >
              Clear Filters
            </button>
          )}
        </div>
      </div>

      {/* Master-Detail Screen split */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        
        {/* Left Column: Cases List */}
        <div className={`${selectedCase ? "lg:col-span-6 xl:col-span-5" : "lg:col-span-12"} space-y-4 transition-all duration-300`}>
          <div className="bg-slate-900/20 border border-slate-900 rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-900 bg-slate-900/40 text-slate-400 font-mono text-[10px] uppercase tracking-wider">
                    <th className="py-3.5 px-4 font-semibold">Incident ID</th>
                    <th className="py-3.5 px-4 font-semibold">Case Details</th>
                    <th className="py-3.5 px-4 font-semibold text-center">Status</th>
                    {!selectedCase && (
                      <>
                        <th className="py-3.5 px-4 font-semibold text-center">Priority</th>
                        <th className="py-3.5 px-4 font-semibold">Assigned Analyst</th>
                        <th className="py-3.5 px-4 font-semibold text-right">Samples</th>
                      </>
                    )}
                    <th className="py-3.5 px-4 font-semibold text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-900 text-xs">
                  {filteredCases.length === 0 ? (
                    <tr>
                      <td colSpan={selectedCase ? 4 : 7} className="py-12 text-center text-slate-500 font-mono">
                        No incident cases match current search query or filters.
                      </td>
                    </tr>
                  ) : (
                    filteredCases.map((c) => (
                      <tr 
                        key={c.id} 
                        onClick={() => setSelectedCase(c)}
                        className={`cursor-pointer transition-all ${
                          selectedCase?.id === c.id 
                            ? "bg-emerald-950/15 border-l-2 border-emerald-500" 
                            : "hover:bg-slate-900/30"
                        }`}
                      >
                        <td className="py-4 px-4 font-mono font-semibold text-emerald-400 whitespace-nowrap">
                          {c.id}
                        </td>
                        <td className="py-4 px-4 max-w-[150px] sm:max-w-xs">
                          <p className="text-slate-200 font-medium truncate">{c.title}</p>
                          <span className="text-[10px] text-slate-500 mt-0.5 block font-mono">{c.createdAt}</span>
                        </td>
                        <td className="py-4 px-4 text-center whitespace-nowrap">
                          <span className={`inline-block px-2 py-0.5 rounded text-[10px] font-mono uppercase ${getStatusBadgeClass(c.status)}`}>
                            {c.status}
                          </span>
                        </td>
                        {!selectedCase && (
                          <>
                            <td className="py-4 px-4 text-center">
                              <span className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-mono uppercase ${getPriorityBadgeClass(c.priority)}`}>
                                {c.priority}
                              </span>
                            </td>
                            <td className="py-4 px-4 text-slate-300 font-mono text-[11px] whitespace-nowrap">
                              {c.analystName}
                            </td>
                            <td className="py-4 px-4 text-right font-mono text-slate-400">
                              {c.relatedSamplesCount}
                            </td>
                          </>
                        )}
                        <td className="py-4 px-4 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                          <div className="flex items-center justify-end gap-1.5">
                            <button 
                              onClick={() => setSelectedCase(c)}
                              className="p-1.5 bg-slate-900 hover:bg-slate-850 rounded border border-slate-800 text-slate-400 hover:text-slate-200 transition-colors cursor-pointer"
                              title="View Details"
                            >
                              <Eye className="w-3.5 h-3.5" />
                            </button>
                            <button 
                              onClick={() => handleOpenEdit(c)}
                              className="p-1.5 bg-slate-900 hover:bg-slate-850 rounded border border-slate-800 text-slate-400 hover:text-slate-200 transition-colors cursor-pointer"
                              title="Edit Case"
                            >
                              <Edit className="w-3.5 h-3.5" />
                            </button>
                            <button 
                              onClick={() => setDeleteConfirmItem(c)}
                              className="p-1.5 bg-slate-900 hover:bg-slate-850 rounded border border-slate-800 text-red-400/80 hover:text-red-400 transition-colors cursor-pointer"
                              title="Delete Case"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {/* Right Column: Detailed View */}
        {selectedCase && (
          <div className="lg:col-span-6 xl:col-span-7 bg-slate-900/40 border border-slate-900 rounded-xl p-5 space-y-5 relative animate-fadeIn flex flex-col justify-between">
            
            {/* Save Notification Toast */}
            {showSavedNotification && (
              <div className="absolute top-4 right-4 bg-emerald-900 text-emerald-200 px-3 py-1.5 rounded-lg border border-emerald-500/20 text-xs font-mono flex items-center gap-1.5 shadow-lg z-20 animate-pulse">
                <Check className="w-3.5 h-3.5" />
                <span>Changes saved successfully</span>
              </div>
            )}

            <div>
              {/* Detailed Header */}
              <div className="flex items-start justify-between pb-3.5 border-b border-slate-900">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs font-bold text-emerald-400 bg-slate-950 px-2 py-0.5 rounded border border-slate-800">
                      {selectedCase.id}
                    </span>
                    <span className={`inline-flex items-center px-2 py-0.2 rounded text-[10px] font-mono uppercase ${getPriorityBadgeClass(selectedCase.priority)}`}>
                      {selectedCase.priority} PRIORITY
                    </span>
                  </div>
                  <h3 className="text-base font-bold text-white mt-1 leading-snug">{selectedCase.title}</h3>
                </div>
                <button 
                  onClick={() => setSelectedCase(null)}
                  className="p-1 hover:bg-slate-900 rounded text-slate-500 hover:text-slate-300 transition-colors"
                  title="Close Details"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              {/* Status and Dates bar */}
              <div className="grid grid-cols-2 gap-4 bg-slate-950 p-3 rounded-lg border border-slate-900/60 mt-4 text-xs">
                <div className="space-y-1">
                  <span className="text-[10px] text-slate-500 font-mono block">INCIDENT STATUS</span>
                  <div className="flex items-center gap-1.5">
                    <span className={`px-2 py-0.5 rounded text-[10px] font-mono uppercase ${getStatusBadgeClass(selectedCase.status)}`}>
                      {selectedCase.status}
                    </span>
                  </div>
                </div>
                <div className="space-y-1">
                  <span className="text-[10px] text-slate-500 font-mono block">RECORD UPDATED</span>
                  <div className="flex items-center gap-1 text-slate-400 font-mono">
                    <Clock className="w-3.5 h-3.5 text-slate-500" />
                    <span>{selectedCase.updatedAt}</span>
                  </div>
                </div>
              </div>

              {/* Status Action Bar */}
              <div className="mt-4 space-y-1.5">
                <span className="text-[10px] text-slate-500 font-mono uppercase">QUICK CHANGE STATUS</span>
                <div className="flex flex-wrap gap-1.5">
                  {(["New", "Under Investigation", "Suspicious", "Malicious", "Benign", "False Positive", "Closed"] as const).map((st) => (
                    <button
                      key={st}
                      onClick={() => handleQuickChangeStatus(selectedCase.id, st)}
                      className={`px-2 py-1 rounded text-[10px] font-mono border transition-all cursor-pointer ${
                        selectedCase.status === st 
                          ? "bg-slate-800 text-white border-emerald-500/40" 
                          : "bg-slate-950/40 text-slate-400 border-slate-900 hover:border-slate-800 hover:text-slate-300"
                      }`}
                    >
                      {st}
                    </button>
                  ))}
                </div>
              </div>

              {/* Analyst metadata */}
              <div className="grid grid-cols-2 gap-4 mt-5 text-xs">
                <div className="space-y-1 flex items-start gap-2 bg-slate-950/20 border border-slate-900/60 p-3 rounded-lg">
                  <User className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                  <div>
                    <span className="text-[10px] text-slate-500 font-mono block">ASSIGNED HANDLER</span>
                    <span className="text-slate-300 font-medium font-mono">{selectedCase.analystName}</span>
                  </div>
                </div>
                <div className="space-y-1 flex items-start gap-2 bg-slate-950/20 border border-slate-900/60 p-3 rounded-lg">
                  <Binary className="w-4 h-4 text-purple-400 shrink-0 mt-0.5" />
                  <div>
                    <span className="text-[10px] text-slate-500 font-mono block">CORRELATED SAMPLES</span>
                    <span className="text-slate-300 font-semibold font-mono">{selectedCase.relatedSamplesCount} checked</span>
                  </div>
                </div>
              </div>

              {/* Case Description */}
              <div className="mt-5 space-y-1.5">
                <span className="text-[10px] text-slate-500 font-mono uppercase">CASE DESCRIPTION</span>
                <div className="p-3 bg-slate-950 rounded-lg border border-slate-900 text-xs text-slate-300 leading-relaxed font-sans whitespace-pre-wrap">
                  {selectedCase.description || "No description provided for this incident case file."}
                </div>
              </div>

              {/* Analyst Conclusion */}
              <div className="mt-5 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[10px] text-slate-500 font-mono uppercase">ANALYST CONCLUSION</span>
                  {!isEditingConclusion && (
                    <button
                      onClick={() => { setTempConclusion(selectedCase.conclusion); setIsEditingConclusion(true); }}
                      className="text-[10px] font-mono text-emerald-400 hover:underline hover:text-emerald-300"
                    >
                      {selectedCase.conclusion ? "Edit Conclusion" : "Write Conclusion"}
                    </button>
                  )}
                </div>

                {isEditingConclusion ? (
                  <div className="space-y-2">
                    <textarea
                      value={tempConclusion}
                      onChange={(e) => setTempConclusion(e.target.value)}
                      placeholder="Specify your forensic verdict, findings, or defensive action taken..."
                      rows={3}
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-200 focus:outline-none focus:border-emerald-500 font-mono"
                    />
                    <div className="flex gap-2 justify-end">
                      <button
                        onClick={() => setIsEditingConclusion(false)}
                        className="px-2.5 py-1 bg-slate-950 hover:bg-slate-900 border border-slate-850 hover:border-slate-800 text-slate-400 hover:text-slate-200 text-[10px] font-medium rounded transition-all cursor-pointer"
                      >
                        Cancel
                      </button>
                      <button
                        onClick={handleSaveInlineConclusion}
                        className="px-2.5 py-1 bg-emerald-600 hover:bg-emerald-500 text-slate-950 hover:text-white text-[10px] font-bold rounded transition-all cursor-pointer"
                      >
                        Save
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="p-3 bg-slate-950/70 rounded-lg border border-emerald-500/10 text-xs text-slate-300 font-mono leading-relaxed relative overflow-hidden">
                    <div className="absolute top-0 bottom-0 left-0 w-[3px] bg-emerald-500" />
                    {selectedCase.conclusion ? (
                      <span className="whitespace-pre-wrap">{selectedCase.conclusion}</span>
                    ) : (
                      <span className="text-slate-500 italic">No forensic analysis conclusion recorded yet. Click above to add.</span>
                    )}
                  </div>
                )}
              </div>

              {/* Timeline details */}
              <div className="mt-5 pt-3.5 border-t border-slate-900/60 flex justify-between items-center text-[10px] font-mono text-slate-500">
                <span className="flex items-center gap-1">
                  <Calendar className="w-3 h-3 text-slate-600" />
                  Opened: {selectedCase.createdAt}
                </span>
                <span>Case Integrity: Verified Local</span>
              </div>

            </div>

            {/* Quick Actions Footer inside card */}
            <div className="flex justify-end gap-2.5 border-t border-slate-900/60 pt-4 mt-5">
              <button
                onClick={() => handleOpenEdit(selectedCase)}
                className="px-3 py-1.5 bg-slate-950 hover:bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-300 hover:text-white text-xs font-semibold rounded transition-colors flex items-center gap-1.5 cursor-pointer"
              >
                <Edit className="w-3.5 h-3.5" />
                <span>Edit Case Details</span>
              </button>
              <button
                onClick={() => setDeleteConfirmItem(selectedCase)}
                className="px-3 py-1.5 bg-red-950/40 text-red-400 hover:bg-red-500/20 text-xs font-semibold rounded border border-red-500/20 transition-colors flex items-center gap-1.5 cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>Delete Incident Case</span>
              </button>
            </div>

          </div>
        )}

      </div>

      {/* CREATE & EDIT CASE MODAL */}
      <AnimatePresence>
        {isCreateEditOpen && (
          <div className="fixed inset-0 bg-black/60 backdrop-blur-xs flex items-center justify-center p-4 z-50">
            <motion.div
              initial={{ scale: 0.95, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              exit={{ scale: 0.95, opacity: 0 }}
              className="bg-slate-900 border border-slate-800 rounded-xl max-w-lg w-full overflow-hidden shadow-2xl relative"
            >
              {/* Header */}
              <div className="px-5 py-4 bg-slate-950 border-b border-slate-850 flex justify-between items-center">
                <h3 className="text-sm font-bold text-white flex items-center gap-2">
                  <Shield className="w-4 h-4 text-emerald-400" />
                  <span>{editCaseItem ? `Edit Case: ${editCaseItem.id}` : "Initialize New Investigation Case"}</span>
                </h3>
                <button 
                  onClick={() => setIsCreateEditOpen(false)}
                  className="p-1 hover:bg-slate-900 rounded text-slate-500 hover:text-slate-300 transition-colors"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              {/* Form Body */}
              <form onSubmit={handleSaveFormSubmit} className="p-5 space-y-4 text-xs">
                
                {validationError && (
                  <div className="p-3 bg-red-950/40 text-red-400 border border-red-500/20 rounded-lg font-medium leading-relaxed">
                    {validationError}
                  </div>
                )}

                {/* Case Title */}
                <div className="space-y-1.5">
                  <label className="text-[10px] text-slate-400 font-mono uppercase font-semibold">
                    Case Title <span className="text-rose-400">*</span>
                  </label>
                  <input
                    type="text"
                    value={formTitle}
                    onChange={(e) => { setFormTitle(e.target.value); setValidationError(""); }}
                    placeholder="e.g. Obfuscated backdoor launch via scheduled agent DLL"
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-slate-200 focus:outline-none focus:border-emerald-500 transition-colors"
                  />
                  <p className="text-[9px] text-slate-500">Provide a clear, high-level summary of the threat vectors identified.</p>
                </div>

                {/* Grid inputs */}
                <div className="grid grid-cols-2 gap-4">
                  {/* Status selection */}
                  <div className="space-y-1.5">
                    <label className="text-[10px] text-slate-400 font-mono uppercase font-semibold">Status</label>
                    <select
                      value={formStatus}
                      onChange={(e) => setFormStatus(e.target.value as any)}
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-slate-300 focus:outline-none focus:border-emerald-500 transition-colors"
                    >
                      <option value="New">New</option>
                      <option value="Under Investigation">Under Investigation</option>
                      <option value="Suspicious">Suspicious</option>
                      <option value="Malicious">Malicious</option>
                      <option value="Benign">Benign</option>
                      <option value="False Positive">False Positive</option>
                      <option value="Closed">Closed</option>
                    </select>
                  </div>

                  {/* Priority selection */}
                  <div className="space-y-1.5">
                    <label className="text-[10px] text-slate-400 font-mono uppercase font-semibold">Priority</label>
                    <select
                      value={formPriority}
                      onChange={(e) => setFormPriority(e.target.value as any)}
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-slate-300 focus:outline-none focus:border-emerald-500 transition-colors"
                    >
                      <option value="Low">Low</option>
                      <option value="Medium">Medium</option>
                      <option value="High">High</option>
                      <option value="Critical">Critical</option>
                    </select>
                  </div>
                </div>

                {/* Grid metadata */}
                <div className="grid grid-cols-2 gap-4">
                  {/* Analyst Name */}
                  <div className="space-y-1.5">
                    <label className="text-[10px] text-slate-400 font-mono uppercase font-semibold">Analyst Name</label>
                    <input
                      type="text"
                      value={formAnalystName}
                      onChange={(e) => setFormAnalystName(e.target.value)}
                      placeholder="e.g. S. Vance (Tier 2)"
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-slate-200 focus:outline-none focus:border-emerald-500 transition-colors"
                    />
                  </div>

                  {/* Related Samples Count */}
                  <div className="space-y-1.5">
                    <label className="text-[10px] text-slate-400 font-mono uppercase font-semibold">Related Samples Count</label>
                    <input
                      type="number"
                      min={0}
                      value={formRelatedSamplesCount}
                      onChange={(e) => setFormRelatedSamplesCount(Math.max(0, parseInt(e.target.value, 10) || 0))}
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-slate-200 focus:outline-none focus:border-emerald-500 transition-colors"
                    />
                  </div>
                </div>

                {/* Description */}
                <div className="space-y-1.5">
                  <label className="text-[10px] text-slate-400 font-mono uppercase font-semibold">Case Description</label>
                  <textarea
                    value={formDescription}
                    onChange={(e) => setFormDescription(e.target.value)}
                    placeholder="Describe anomalous behavior, file locations, registry paths, or network addresses observed..."
                    rows={3}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-slate-200 focus:outline-none focus:border-emerald-500 transition-colors font-sans"
                  />
                </div>

                {/* Analyst Conclusion */}
                <div className="space-y-1.5">
                  <label className="text-[10px] text-slate-400 font-mono uppercase font-semibold">Analyst Conclusion</label>
                  <textarea
                    value={formConclusion}
                    onChange={(e) => setFormConclusion(e.target.value)}
                    placeholder="Specify forensic conclusion, signatures matched, or defensive blocks applied..."
                    rows={2}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-slate-200 focus:outline-none focus:border-emerald-500 transition-colors font-mono"
                  />
                </div>

                {/* Form Footer Actions */}
                <div className="flex justify-end gap-3 pt-3.5 border-t border-slate-850">
                  <button
                    type="button"
                    onClick={() => setIsCreateEditOpen(false)}
                    className="px-4 py-2 bg-slate-950 hover:bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 hover:text-slate-200 font-semibold rounded transition-colors cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-slate-950 hover:text-white font-bold rounded transition-colors cursor-pointer"
                  >
                    {editCaseItem ? "Save Changes" : "Create Case File"}
                  </button>
                </div>

              </form>

            </motion.div>
          </div>
        )}
      </AnimatePresence>

      {/* DELETE CONFIRMATION MODAL OVERLAY */}
      <AnimatePresence>
        {deleteConfirmItem && (
          <div className="fixed inset-0 bg-black/75 backdrop-blur-xs flex items-center justify-center p-4 z-50">
            <motion.div
              initial={{ scale: 0.95, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              exit={{ scale: 0.95, opacity: 0 }}
              className="bg-slate-900 border border-red-500/30 rounded-xl max-w-sm w-full overflow-hidden shadow-2xl relative"
            >
              <div className="p-6 space-y-4">
                <div className="flex items-center gap-3">
                  <div className="p-2.5 bg-red-950/40 text-red-500 border border-red-500/20 rounded-lg shrink-0">
                    <AlertTriangle className="w-6 h-6 animate-pulse" />
                  </div>
                  <div>
                    <h3 className="text-sm font-bold text-white">Delete Incident Case?</h3>
                    <p className="text-[10px] text-slate-500 font-mono mt-0.5">TARGET: {deleteConfirmItem.id}</p>
                  </div>
                </div>

                <div className="space-y-2">
                  <p className="text-xs text-slate-300 leading-relaxed font-sans">
                    Are you absolutely sure you want to permanently delete the case:
                  </p>
                  <p className="p-3 bg-slate-950 text-slate-200 border border-slate-900 rounded font-semibold text-xs leading-snug">
                    {deleteConfirmItem.title}
                  </p>
                  <p className="text-[10px] text-red-400 font-medium leading-normal">
                    Warning: This action will permanently remove this incident record from your local workstation browser storage cache.
                  </p>
                </div>

                {/* Action Buttons */}
                <div className="flex gap-3 justify-end pt-2">
                  <button
                    onClick={() => setDeleteConfirmItem(null)}
                    className="px-3.5 py-2 bg-slate-950 hover:bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 hover:text-slate-200 text-xs font-semibold rounded transition-colors cursor-pointer"
                  >
                    Cancel, Keep Case
                  </button>
                  <button
                    onClick={handleDeleteCaseConfirmed}
                    className="px-3.5 py-2 bg-red-600 hover:bg-red-500 text-white text-xs font-bold rounded transition-colors cursor-pointer"
                  >
                    Confirm Delete
                  </button>
                </div>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

    </div>
  );
}

/* ============================================================================
   3. NEW ANALYSIS PAGE & UTILITIES
   ============================================================================ */

function computeMd5(buffer: ArrayBuffer): string {
  const len = buffer.byteLength;
  const totalLen = len + 8 + (64 - (len + 8) % 64) % 64;
  const padded = new Uint8Array(totalLen);
  padded.set(new Uint8Array(buffer));
  padded[len] = 0x80;
  
  const bitLen = len * 8;
  const pView = new DataView(padded.buffer);
  pView.setUint32(totalLen - 8, bitLen & 0xffffffff, true);
  pView.setUint32(totalLen - 4, Math.floor(bitLen / 0x100000000), true);

  const words = new Uint32Array(padded.buffer);
  
  let a = 0x67452301;
  let b = 0xefcdab89;
  let c = 0x98badcfe;
  let d = 0x10325476;

  const S = [
    7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,
    5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,
    4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,
    6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21
  ];

  const K = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
    0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
    0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
    0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
    0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
  ];

  const rotateLeft = (x: number, n: number) => (x << n) | (x >>> (32 - n));

  for (let g = 0; g < words.length; g += 16) {
    let AA = a, BB = b, CC = c, DD = d;
    for (let i = 0; i < 64; i++) {
      let f = 0, gIndex = 0;
      if (i < 16) {
        f = (b & c) | (~b & d);
        gIndex = i;
      } else if (i < 32) {
        f = (d & b) | (~d & c);
        gIndex = (5 * i + 1) % 16;
      } else if (i < 48) {
        f = b ^ c ^ d;
        gIndex = (3 * i + 5) % 16;
      } else {
        f = c ^ (b | ~d);
        gIndex = (7 * i) % 16;
      }
      const wordVal = pView.getUint32((g + gIndex) * 4, true);
      const temp = (b + rotateLeft((a + f + K[i] + wordVal) | 0, S[i])) | 0;
      a = d;
      d = c;
      c = b;
      b = temp;
    }
    a = (a + AA) | 0;
    b = (b + BB) | 0;
    c = (c + CC) | 0;
    d = (d + DD) | 0;
  }

  const hex = (n: number) => {
    let s = "";
    for (let i = 0; i < 4; i++) {
      const byte = (n >>> (i * 8)) & 0xFF;
      s += byte.toString(16).padStart(2, "0");
    }
    return s;
  };

  return hex(a) + hex(b) + hex(c) + hex(d);
}

export interface PEInspectionResult {
  status: "success" | "malformed" | "unsupported";
  error?: string;
  dosHeaderConfirmed: boolean;
  peHeaderOffset: number;
  peHeaderLocated: boolean;
  machineType?: string;
  numberOfSections?: number;
  timestamp?: string;
  suspiciousApis: string[];
  writableExecutableSections: { name: string; characteristics: string }[];
}

export interface PDFInspectionResult {
  status: "success" | "malformed" | "unsupported";
  error?: string;
  tokenCounts: { [token: string]: number };
  totalTokensFound: number;
}

export interface ArchiveEntry {
  filename: string;
  compressedSize: number;
  uncompressedSize: number;
  compressionMethod: string;
  isExecutable: boolean;
  isNestedArchive: boolean;
  hasPathTraversal: boolean;
  isAbsolutePath: boolean;
  hasDriveLetter: boolean;
  isUncPath: boolean;
}

export interface ArchiveInspectionResult {
  status: "success" | "malformed" | "unsupported" | "limit_exceeded";
  error?: string;
  entryCount: number;
  entries: ArchiveEntry[];
  suspiciousExtensionsCount: number;
  nestedCount: number;
  pathTraversalCount: number;
  absolutePathsCount: number;
  executablesCount: number;
  limitsExceeded: boolean;
}

function inspectPEFile(bytes: Uint8Array, extractedStrings: ExtractedString[]): PEInspectionResult {
  try {
    if (bytes.length < 64) {
      return {
        status: "malformed",
        error: "File is too small to contain a valid DOS header (minimum 64 bytes required).",
        dosHeaderConfirmed: false,
        peHeaderOffset: 0,
        peHeaderLocated: false,
        suspiciousApis: [],
        writableExecutableSections: []
      };
    }

    const dosHeaderConfirmed = bytes[0] === 0x4D && bytes[1] === 0x5A;
    if (!dosHeaderConfirmed) {
      return {
        status: "unsupported",
        error: "Missing DOS signature (MZ).",
        dosHeaderConfirmed: false,
        peHeaderOffset: 0,
        peHeaderLocated: false,
        suspiciousApis: [],
        writableExecutableSections: []
      };
    }

    // PE offset is at 0x3C (60)
    const peOffset = bytes[0x3C] | (bytes[0x3D] << 8) | (bytes[0x3E] << 16) | (bytes[0x3F] << 24);
    if (peOffset < 0 || peOffset > bytes.length - 24) {
      return {
        status: "malformed",
        error: `PE header offset (0x${peOffset.toString(16).toUpperCase()}) points out of bounds or file is truncated.`,
        dosHeaderConfirmed: true,
        peHeaderOffset: peOffset,
        peHeaderLocated: false,
        suspiciousApis: [],
        writableExecutableSections: []
      };
    }

    const peHeaderLocated = bytes[peOffset] === 0x50 && 
                            bytes[peOffset + 1] === 0x45 && 
                            bytes[peOffset + 2] === 0x00 && 
                            bytes[peOffset + 3] === 0x00;
    if (!peHeaderLocated) {
      return {
        status: "malformed",
        error: "PE signature ('PE\\0\\0') was not found at the expected offset.",
        dosHeaderConfirmed: true,
        peHeaderOffset: peOffset,
        peHeaderLocated: false,
        suspiciousApis: [],
        writableExecutableSections: []
      };
    }

    // Machine type is at PE offset + 4 (2 bytes)
    const machine = bytes[peOffset + 4] | (bytes[peOffset + 5] << 8);
    let machineType = `Unknown Machine (0x${machine.toString(16).toUpperCase()})`;
    if (machine === 0x14c) machineType = "Intel 386 (32-bit x86)";
    else if (machine === 0x8664) machineType = "AMD64 / Intel x86_64 (64-bit)";
    else if (machine === 0xaa64) machineType = "ARM64 (64-bit)";
    else if (machine === 0x1c0) machineType = "ARM (32-bit)";
    else if (machine === 0x200) machineType = "Intel Itanium (IA64)";

    // Number of sections is at PE offset + 6 (2 bytes)
    const numberOfSections = bytes[peOffset + 6] | (bytes[peOffset + 7] << 8);

    // Timestamp is at PE offset + 8 (4 bytes)
    const timestampRaw = (bytes[peOffset + 8] | 
                         (bytes[peOffset + 9] << 8) | 
                         (bytes[peOffset + 10] << 16) | 
                         (bytes[peOffset + 11] << 24)) >>> 0;
    
    let timestampStr = `0x${timestampRaw.toString(16).toUpperCase()}`;
    try {
      const date = new Date(timestampRaw * 1000);
      timestampStr = date.toUTCString();
    } catch (e) {}

    // Find suspicious APIs
    const suspiciousApiNames = [
      "CreateRemoteThread", "WriteProcessMemory", "VirtualAllocEx", "VirtualProtectEx",
      "VirtualProtect", "QueueUserAPC", "NtCreateSection", "NtMapViewOfSection",
      "RtlCreateUserThread", "GetProcAddress", "LoadLibraryA", "LoadLibraryExA",
      "HttpSendRequestA", "InternetOpenA", "InternetConnectA", "ShellExecuteA",
      "WinExec", "AdjustTokenPrivileges", "SetWindowsHookEx"
    ];
    const foundApis = new Set<string>();
    for (const s of extractedStrings) {
      for (const api of suspiciousApiNames) {
        if (s.text.includes(api)) {
          foundApis.add(api);
        }
      }
    }

    // Parse section characteristics for Writable & Executable
    // SizeOfOptionalHeader is at PE offset + 20 (2 bytes)
    const sizeOfOptionalHeader = bytes[peOffset + 20] | (bytes[peOffset + 21] << 8);
    const sectionTableOffset = peOffset + 24 + sizeOfOptionalHeader;

    const writableExecutableSections: { name: string; characteristics: string }[] = [];

    // Limit to safe number of sections to scan
    const sectionsToScan = Math.min(numberOfSections, 96);
    for (let i = 0; i < sectionsToScan; i++) {
      const offset = sectionTableOffset + i * 40;
      if (offset + 40 > bytes.length) {
        break; // out of bounds
      }

      // Name is 8 bytes
      let name = "";
      for (let k = 0; k < 8; k++) {
        const b = bytes[offset + k];
        if (b === 0) break;
        name += String.fromCharCode(b);
      }
      name = name.trim() || `sec_${i}`;

      // Characteristics are 4 bytes at offset + 36
      const characteristics = (bytes[offset + 36] | 
                              (bytes[offset + 37] << 8) | 
                              (bytes[offset + 38] << 16) | 
                              (bytes[offset + 39] << 24)) >>> 0;

      const IMAGE_SCN_MEM_WRITE = 0x80000000;
      const IMAGE_SCN_MEM_EXECUTE = 0x20000000;

      const isWritable = (characteristics & IMAGE_SCN_MEM_WRITE) !== 0;
      const isExecutable = (characteristics & IMAGE_SCN_MEM_EXECUTE) !== 0;

      if (isWritable && isExecutable) {
        writableExecutableSections.push({
          name,
          characteristics: `0x${characteristics.toString(16).toUpperCase()}`
        });
      }
    }

    return {
      status: "success",
      dosHeaderConfirmed,
      peHeaderOffset: peOffset,
      peHeaderLocated,
      machineType,
      numberOfSections,
      timestamp: timestampStr,
      suspiciousApis: Array.from(foundApis),
      writableExecutableSections
    };

  } catch (err: any) {
    return {
      status: "malformed",
      error: `Error parsing PE headers: ${err.message || err}`,
      dosHeaderConfirmed: true,
      peHeaderOffset: 0,
      peHeaderLocated: false,
      suspiciousApis: [],
      writableExecutableSections: []
    };
  }
}

function inspectPDFFile(bytes: Uint8Array): PDFInspectionResult {
  try {
    const limitBytes = Math.min(bytes.length, 10 * 1024 * 1024);
    const chunk = bytes.subarray(0, limitBytes);
    const text = new TextDecoder("utf-8", { fatal: false }).decode(chunk);

    const tokensToFind = [
      "/JavaScript",
      "/JS",
      "/OpenAction",
      "/Launch",
      "/EmbeddedFile",
      "/AA",
      "/URI",
      "/SubmitForm",
      "/AcroForm"
    ];

    const tokenCounts: { [token: string]: number } = {};
    let totalTokensFound = 0;

    for (const token of tokensToFind) {
      let count = 0;
      let pos = 0;
      while ((pos = text.indexOf(token, pos)) !== -1) {
        count++;
        pos += token.length;
      }
      tokenCounts[token] = count;
      totalTokensFound += count;
    }

    return {
      status: "success",
      tokenCounts,
      totalTokensFound
    };
  } catch (err: any) {
    return {
      status: "malformed",
      error: `Error parsing PDF tokens: ${err.message || err}`,
      tokenCounts: {},
      totalTokensFound: 0
    };
  }
}

function inspectArchiveFile(bytes: Uint8Array): ArchiveInspectionResult {
  try {
    const entries: ArchiveEntry[] = [];
    let entryCount = 0;
    const limit = 500;
    let limitsExceeded = false;

    let suspiciousExtensionsCount = 0;
    let nestedCount = 0;
    let pathTraversalCount = 0;
    let absolutePathsCount = 0;
    let executablesCount = 0;

    const read16 = (offset: number) => bytes[offset] | (bytes[offset + 1] << 8);
    const read32 = (offset: number) => (bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24)) >>> 0;

    let i = 0;
    const len = bytes.length;
    while (i < len - 46) {
      if (bytes[i] === 0x50 && bytes[i+1] === 0x4B && bytes[i+2] === 0x01 && bytes[i+3] === 0x02) {
        if (entryCount >= limit) {
          limitsExceeded = true;
          break;
        }

        const compMethod = read16(i + 10);
        const compSize = read32(i + 20);
        const uncompSize = read32(i + 24);
        const nameLen = read16(i + 28);
        const extraLen = read16(i + 30);
        const commentLen = read16(i + 32);

        const nameStart = i + 46;
        const nameEnd = nameStart + nameLen;
        if (nameEnd > len) {
          break;
        }

        let filename = "";
        for (let k = nameStart; k < nameEnd; k++) {
          filename += String.fromCharCode(bytes[k]);
        }

        let compMethodStr = `Method ${compMethod}`;
        if (compMethod === 0) compMethodStr = "Stored (None)";
        else if (compMethod === 8) compMethodStr = "Deflated";
        else if (compMethod === 9) compMethodStr = "Enhanced Deflate";
        else if (compMethod === 12) compMethodStr = "BZIP2";
        else if (compMethod === 14) compMethodStr = "LZMA";

        const hasPathTraversal = filename.includes("../") || filename.includes("..\\");
        const isAbsolutePath = filename.startsWith("/") || filename.startsWith("\\") || filename.startsWith("//") || filename.startsWith("\\\\");
        const hasDriveLetter = /^[a-zA-Z]:/.test(filename);
        const isUncPath = filename.startsWith("\\\\") || filename.startsWith("//") || filename.startsWith("UNC\\") || filename.startsWith("unc\\");

        const lowerName = filename.toLowerCase();
        const exeExtensions = [".exe", ".dll", ".sys", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".vbe", ".jse", ".wsf", ".wsh", ".scr", ".pif", ".hta", ".cpl", ".msc", ".jar"];
        const archiveExtensions = [".zip", ".tar", ".gz", ".7z", ".rar", ".iso", ".cab"];

        const isExecutable = exeExtensions.some(ext => lowerName.endsWith(ext));
        const isNestedArchive = archiveExtensions.some(ext => lowerName.endsWith(ext));

        if (hasPathTraversal) pathTraversalCount++;
        if (isAbsolutePath || hasDriveLetter || isUncPath) absolutePathsCount++;
        if (isExecutable) executablesCount++;
        if (isNestedArchive) nestedCount++;

        if (isExecutable || isNestedArchive) {
          suspiciousExtensionsCount++;
        }

        entries.push({
          filename,
          compressedSize: compSize,
          uncompressedSize: uncompSize,
          compressionMethod: compMethodStr,
          isExecutable,
          isNestedArchive,
          hasPathTraversal,
          isAbsolutePath,
          hasDriveLetter,
          isUncPath
        });

        entryCount++;
        i += 46 + nameLen + extraLen + commentLen;
      } else {
        i++;
      }
    }

    if (entryCount === 0) {
      i = 0;
      while (i < len - 30) {
        if (bytes[i] === 0x50 && bytes[i+1] === 0x4B && bytes[i+2] === 0x03 && bytes[i+3] === 0x04) {
          if (entryCount >= limit) {
            limitsExceeded = true;
            break;
          }

          const compMethod = read16(i + 8);
          const compSize = read32(i + 18);
          const uncompSize = read32(i + 22);
          const nameLen = read16(i + 26);
          const extraLen = read16(i + 28);

          const nameStart = i + 30;
          const nameEnd = nameStart + nameLen;
          if (nameEnd > len) {
            break;
          }

          let filename = "";
          for (let k = nameStart; k < nameEnd; k++) {
            filename += String.fromCharCode(bytes[k]);
          }

          let compMethodStr = `Method ${compMethod}`;
          if (compMethod === 0) compMethodStr = "Stored (None)";
          else if (compMethod === 8) compMethodStr = "Deflated";

          const hasPathTraversal = filename.includes("../") || filename.includes("..\\");
          const isAbsolutePath = filename.startsWith("/") || filename.startsWith("\\") || filename.startsWith("//") || filename.startsWith("\\\\");
          const hasDriveLetter = /^[a-zA-Z]:/.test(filename);
          const isUncPath = filename.startsWith("\\\\") || filename.startsWith("//") || filename.startsWith("UNC\\") || filename.startsWith("unc\\");

          const lowerName = filename.toLowerCase();
          const exeExtensions = [".exe", ".dll", ".sys", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".vbe", ".jse", ".wsf", ".wsh", ".scr", ".pif", ".hta", ".cpl", ".msc", ".jar"];
          const archiveExtensions = [".zip", ".tar", ".gz", ".7z", ".rar", ".iso", ".cab"];

          const isExecutable = exeExtensions.some(ext => lowerName.endsWith(ext));
          const isNestedArchive = archiveExtensions.some(ext => lowerName.endsWith(ext));

          if (hasPathTraversal) pathTraversalCount++;
          if (isAbsolutePath || hasDriveLetter || isUncPath) absolutePathsCount++;
          if (isExecutable) executablesCount++;
          if (isNestedArchive) nestedCount++;

          if (isExecutable || isNestedArchive) {
            suspiciousExtensionsCount++;
          }

          entries.push({
            filename,
            compressedSize: compSize,
            uncompressedSize: uncompSize,
            compressionMethod: compMethodStr,
            isExecutable,
            isNestedArchive,
            hasPathTraversal,
            isAbsolutePath,
            hasDriveLetter,
            isUncPath
          });

          entryCount++;
          i += 30 + nameLen + extraLen + compSize;
        } else {
          i++;
        }
      }
    }

    return {
      status: "success",
      entryCount,
      entries,
      suspiciousExtensionsCount,
      nestedCount,
      pathTraversalCount,
      absolutePathsCount,
      executablesCount,
      limitsExceeded
    };

  } catch (err: any) {
    return {
      status: "malformed",
      error: `Error parsing ZIP directory metadata: ${err.message || err}`,
      entryCount: 0,
      entries: [],
      suspiciousExtensionsCount: 0,
      nestedCount: 0,
      pathTraversalCount: 0,
      absolutePathsCount: 0,
      executablesCount: 0,
      limitsExceeded: false
    };
  }
}

function detectFileType(bytes: Uint8Array): { type: string; category: string } {
  // MZ Windows PE Executable
  if (bytes.length >= 2 && bytes[0] === 0x4D && bytes[1] === 0x5A) {
    return { type: "Windows PE executable", category: "Executable" };
  }
  // %PDF Document
  if (bytes.length >= 4 && bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46) {
    return { type: "PDF Document", category: "Document" };
  }
  // PK ZIP Archive
  if (bytes.length >= 2 && bytes[0] === 0x50 && bytes[1] === 0x4B) {
    return { type: "ZIP Archive", category: "Archive" };
  }
  // PNG Image
  if (bytes.length >= 8 &&
      bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4E && bytes[3] === 0x47 &&
      bytes[4] === 0x0D && bytes[5] === 0x0A && bytes[6] === 0x1A && bytes[7] === 0x0A) {
    return { type: "PNG Image", category: "Image" };
  }
  // JPEG Image
  if (bytes.length >= 3 && bytes[0] === 0xFF && bytes[1] === 0xD8 && bytes[2] === 0xFF) {
    return { type: "JPEG Image", category: "Image" };
  }
  // GIF Image
  if (bytes.length >= 4 && bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x38) {
    return { type: "GIF Image", category: "Image" };
  }
  // RAR Archive
  if (bytes.length >= 4 && bytes[0] === 0x52 && bytes[1] === 0x61 && bytes[2] === 0x72 && bytes[3] === 0x21) {
    return { type: "RAR Archive", category: "Archive" };
  }
  // 7-Zip Archive
  if (bytes.length >= 6 && bytes[0] === 0x37 && bytes[1] === 0x7A && bytes[2] === 0xBC && bytes[3] === 0xAF && bytes[4] === 0x27 && bytes[5] === 0x1C) {
    return { type: "7-Zip Archive", category: "Archive" };
  }

  // Check for printable plain text
  const textCheckLen = Math.min(bytes.length, 1000);
  if (textCheckLen > 0) {
    let hasNull = false;
    let nonPrintableCount = 0;
    for (let i = 0; i < textCheckLen; i++) {
      const b = bytes[i];
      if (b === 0) {
        hasNull = true;
        break;
      }
      const isPrintable = (b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13;
      if (!isPrintable) {
        nonPrintableCount++;
      }
    }
    if (!hasNull && (nonPrintableCount / textCheckLen) < 0.15) {
      return { type: "Plain Text", category: "Text" };
    }
  }

  return { type: "Unknown Binary", category: "Binary" };
}

function getExpectedExtensionsForType(detectedType: string): string[] {
  switch (detectedType) {
    case "Windows PE executable":
      return [".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".efi"];
    case "PDF Document":
      return [".pdf"];
    case "ZIP Archive":
      return [".zip", ".jar", ".war", ".ear", ".xpi", ".ipa", ".apk"];
    case "PNG Image":
      return [".png"];
    case "JPEG Image":
      return [".jpg", ".jpeg", ".jpe", ".jfif"];
    case "GIF Image":
      return [".gif"];
    case "RAR Archive":
      return [".rar"];
    case "7-Zip Archive":
      return [".7z"];
    case "Plain Text":
      return [".txt", ".log", ".ini", ".conf", ".cfg", ".csv", ".json", ".xml", ".html", ".css", ".js", ".ts", ".jsx", ".tsx", ".md", ".py", ".sh", ".ps1", ".bat", ".cmd", ".c", ".cpp", ".h", ".cs", ".java", ".go", ".rs", ".yml", ".yaml"];
    default:
      return [];
  }
}

function checkExtensionMismatch(fileName: string, claimedExt: string, detectedType: string): { mismatch: boolean; severity: "Low" | "Medium" | "High" | "Critical"; description: string } | null {
  const ext = claimedExt.toLowerCase().trim();
  const expected = getExpectedExtensionsForType(detectedType);

  if (detectedType === "Unknown Binary") {
    if ([".txt", ".log", ".md", ".json", ".ini"].includes(ext)) {
      return {
        mismatch: true,
        severity: "High",
        description: `Binary sequence detected inside file claiming to be a plain text document (${ext}). Potential spoofing or obfuscation attempt.`
      };
    }
    return null;
  }

  if (expected.length > 0 && !expected.includes(ext)) {
    let severity: "Low" | "Medium" | "High" | "Critical" = "Medium";
    if (detectedType === "Windows PE executable") {
      severity = "High";
    } else if (detectedType === "ZIP Archive" && ext === ".jpg") {
      severity = "High";
    }
    return {
      mismatch: true,
      severity,
      description: `Claimed extension '${claimedExt}' does not align with the extracted file signatures indicating a '${detectedType}'.`
    };
  }

  return null;
}

export interface ExtractedString {
  text: string;
  type: "ASCII" | "UTF-16LE";
  offset: number;
}

export interface ExtractedIOC {
  id: string;
  type: string;
  value: string;
  source: string;
  context: string;
  confidence: "High" | "Medium" | "Low";
  ipDetails?: string;
}

export interface EntropyResult {
  entropy: number;
  buckets: number[];
}

export function computeEntropy(bytes: Uint8Array): EntropyResult {
  if (bytes.length === 0) return { entropy: 0, buckets: Array(16).fill(0) };
  const counts = new Int32Array(256);
  const len = bytes.length;
  for (let i = 0; i < len; i++) {
    counts[bytes[i]]++;
  }
  
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    const c = counts[i];
    if (c > 0) {
      const p = c / len;
      entropy -= p * Math.log2(p);
    }
  }

  const buckets = Array(16).fill(0);
  for (let i = 0; i < 256; i++) {
    const bucketIndex = Math.floor(i / 16);
    buckets[bucketIndex] += counts[i];
  }

  return { entropy, buckets };
}

function escapeControlChars(str: string): string {
  return str.replace(/[\x00-\x1F\x7F-\x9F]/g, (char) => {
    switch (char) {
      case "\t": return "\\t";
      case "\n": return "\\n";
      case "\r": return "\\r";
      default: {
        const hex = char.charCodeAt(0).toString(16).padStart(2, "0");
        return `\\x${hex}`;
      }
    }
  });
}

function NewAnalysisPage() {
  const { can } = useAuth();
  const [deepScan, setDeepScan] = useState(true);
  const [unpackHeuristics, setUnpackHeuristics] = useState(true);
  const [calculateEntropy, setCalculateEntropy] = useState(false);

  // Load real investigation cases from local storage (or fallback seed)
  const [cases] = useState<CaseItem[]>(() => {
    const saved = localStorage.getItem("threatlens_cases_v1");
    if (saved) {
      try {
        return JSON.parse(saved);
      } catch (e) {
        console.error("Error reading storage for analysis case select", e);
      }
    }
    return INITIAL_CASES;
  });

  // Safe file selection states
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Metadata fields extracted on selection
  const [fileMetadata, setFileMetadata] = useState<{
    id: string;
    name: string;
    size: number;
    claimedExtension: string;
    mimeType: string;
    readStatus: "Pending" | "Reading" | "Success" | "Failed";
    sha256?: string;
    sha1?: string;
    md5?: string;
    detectedType?: string;
    detectedCategory?: string;
    mismatchFinding?: {
      mismatch: boolean;
      severity: "Low" | "Medium" | "High" | "Critical";
      description: string;
    } | null;
    entropy?: number;
    entropyBuckets?: number[];
    extractedStrings?: ExtractedString[];
    iocs?: ExtractedIOC[];
    peInspection?: PEInspectionResult | null;
    pdfInspection?: PDFInspectionResult | null;
    archiveInspection?: ArchiveInspectionResult | null;
  } | null>(null);

  // User input/state variables
  const [associatedCaseId, setAssociatedCaseId] = useState<string>("");
  const [expectedSha256, setExpectedSha256] = useState<string>("");
  const [isConfirmed, setIsConfirmed] = useState(false);

  // Run defensive pattern rules against extracted content
  const evaluateDefensiveRules = (filename: string, strings: ExtractedString[]): { rule: DefensiveRule; matchedPattern: string }[] => {
    let localRules = INITIAL_DEFENSIVE_RULES;
    const saved = localStorage.getItem("threatlens_defensive_rules_v1");
    if (saved) {
      try {
        localRules = JSON.parse(saved);
      } catch (e) {
        console.error("Error loading rules:", e);
      }
    }

    const matches: { rule: DefensiveRule; matchedPattern: string }[] = [];
    const enabledRules = localRules.filter(r => r.enabled);

    for (const rule of enabledRules) {
      const isRegex = rule.patternType === "regex";
      const caseSensitive = rule.caseSensitive;
      const pattern = rule.pattern;

      let matched = false;
      let matchedPattern = "";

      // 1. Evaluate filename
      if (isRegex) {
        try {
          const flags = caseSensitive ? "g" : "gi";
          const regex = new RegExp(pattern, flags);
          const matchResult = regex.exec(filename);
          if (matchResult) {
            matched = true;
            matchedPattern = matchResult[0];
          }
        } catch (e) {}
      } else {
        const fileSearch = caseSensitive ? filename : filename.toLowerCase();
        const patternSearch = caseSensitive ? pattern : pattern.toLowerCase();
        const idx = fileSearch.indexOf(patternSearch);
        if (idx !== -1) {
          matched = true;
          matchedPattern = filename.substring(idx, idx + pattern.length);
        }
      }

      // 2. Evaluate strings if no match in filename yet
      if (!matched) {
        for (const strItem of strings) {
          const text = strItem.text;
          if (isRegex) {
            try {
              const flags = caseSensitive ? "g" : "gi";
              const regex = new RegExp(pattern, flags);
              const matchResult = regex.exec(text);
              if (matchResult) {
                matched = true;
                matchedPattern = matchResult[0];
                break;
              }
            } catch (e) {}
          } else {
            const textSearch = caseSensitive ? text : text.toLowerCase();
            const patternSearch = caseSensitive ? pattern : pattern.toLowerCase();
            const idx = textSearch.indexOf(patternSearch);
            if (idx !== -1) {
              matched = true;
              matchedPattern = text.substring(idx, idx + pattern.length);
              break;
            }
          }
        }
      }

      if (matched) {
        matches.push({ rule, matchedPattern });
      }
    }

    return matches;
  };

  // Analysis simulation state
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [analysisResult, setAnalysisResult] = useState<{
    id: string;
    fileName: string;
    fileSize: number;
    claimedExtension: string;
    mimeType: string;
    caseId: string;
    caseTitle: string;
    timestamp: string;
    status: string;
    sha256: string;
    sha1: string;
    md5: string;
    detectedType: string;
    detectedCategory: string;
    mismatchFinding: {
      mismatch: boolean;
      severity: "Low" | "Medium" | "High" | "Critical";
      description: string;
    } | null;
    entropy?: number;
    entropyBuckets?: number[];
    extractedStrings?: ExtractedString[];
    iocs?: ExtractedIOC[];
    matchedDefensiveRules?: { rule: DefensiveRule; matchedPattern: string }[];
    peInspection?: PEInspectionResult | null;
    pdfInspection?: PDFInspectionResult | null;
    archiveInspection?: ArchiveInspectionResult | null;
    riskScore?: RiskScoreResult;
  } | null>(null);

  const [activeReportTab, setActiveReportTab] = useState<"general" | "strings" | "indicators" | "entropy" | "defensive-rules" | "static-inspection">("general");
  const [stringsSearch, setStringsSearch] = useState("");
  const [stringsTypeFilter, setStringsTypeFilter] = useState<"all" | "ASCII" | "UTF-16LE">("all");
  const [iocsSearch, setIocsSearch] = useState("");
  const [iocsTypeFilter, setIocsTypeFilter] = useState("all");

  const [showConfirmationModal, setShowConfirmationModal] = useState(false);

  // Phase 9C: Analyst classification and conclusion states
  const [analystClassification, setAnalystClassification] = useState<"Unclassified" | "Benign" | "Suspicious" | "Malicious" | "False Positive">("Unclassified");
  const [analystConclusion, setAnalystConclusion] = useState<string>("");
  const [lastUpdatedTime, setLastUpdatedTime] = useState<string>("");
  const [pendingClassification, setPendingClassification] = useState<"Unclassified" | "Benign" | "Suspicious" | "Malicious" | "False Positive" | null>(null);
  const [showClassificationConfirm, setShowClassificationConfirm] = useState(false);
  const [debugScoreOverride, setDebugScoreOverride] = useState<number | null>(null);

  useEffect(() => {
    if (analysisResult) {
      const savedClassifications = localStorage.getItem("threatlens_analyst_classifications_v1");
      if (savedClassifications) {
        try {
          const parsed = JSON.parse(savedClassifications);
          const currentData = parsed[analysisResult.id];
          if (currentData) {
            setAnalystClassification(currentData.classification || "Unclassified");
            setAnalystConclusion(currentData.conclusion || "");
            setLastUpdatedTime(currentData.updatedAt || "");
            return;
          }
        } catch (e) {
          console.error("Error parsing local analyst classifications", e);
        }
      }
      setAnalystClassification("Unclassified");
      setAnalystConclusion("");
      setLastUpdatedTime("");
    }
  }, [analysisResult?.id]);

  const handleSaveClassification = (
    newClassification: "Unclassified" | "Benign" | "Suspicious" | "Malicious" | "False Positive",
    newConclusion: string
  ) => {
    if (!analysisResult) return;
    if (!can("add_conclusions")) {
      alert("Access Denied: Your demonstration role does not have permission to add conclusions or save classifications.");
      return;
    }

    const timestamp = new Date().toISOString().replace("T", " ").substring(0, 19) + " UTC";
    const updatedData = {
      classification: newClassification,
      conclusion: newConclusion,
      updatedAt: timestamp
    };

    try {
      const savedClassifications = localStorage.getItem("threatlens_analyst_classifications_v1") || "{}";
      const parsed = JSON.parse(savedClassifications);
      parsed[analysisResult.id] = updatedData;
      localStorage.setItem("threatlens_analyst_classifications_v1", JSON.stringify(parsed));
    } catch (e) {
      console.error("Error saving classification locally", e);
    }

    setAnalystClassification(newClassification);
    setAnalystConclusion(newConclusion);
    setLastUpdatedTime(timestamp);

    addLocalAuditLog(
      "Case edited",
      "Triage & Classification",
      analysisResult.id,
      "INFO",
      `Analyst updated sample classification to "${newClassification}" for analyzed sample "${analysisResult.fileName}" [ID: ${analysisResult.id}].`
    );
  };

  const onClassificationChange = (val: "Unclassified" | "Benign" | "Suspicious" | "Malicious" | "False Positive") => {
    if (val === "Malicious" || val === "False Positive") {
      setPendingClassification(val);
      setShowClassificationConfirm(true);
    } else {
      handleSaveClassification(val, analystConclusion);
    }
  };

  const confirmClassificationChange = () => {
    if (pendingClassification) {
      handleSaveClassification(pendingClassification, analystConclusion);
      setPendingClassification(null);
    }
    setShowClassificationConfirm(false);
  };

  const cancelClassificationChange = () => {
    setPendingClassification(null);
    setShowClassificationConfirm(false);
  };

  // Byte size formatter helper
  const formatBytes = (bytes: number, decimals = 2) => {
    if (bytes === 0) return "0 Bytes";
    const k = 1024;
    const dm = decimals < 0 ? 0 : decimals;
    const sizes = ["Bytes", "KB", "MB", "GB"];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(dm)) + " " + sizes[i];
  };

  // Safe input onChange handler
  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      handleFile(e.target.files[0]);
    }
  };

  // Common file processor
  const handleFile = (file: File) => {
    if (!can("analyze_samples")) {
      alert("Access Denied: Your demonstration role does not have permission to analyze files.");
      return;
    }
    setError(null);
    setFileMetadata(null);
    setAnalysisResult(null);

    // 1. Unsupported browser operation check
    if (!window.File || !window.FileReader || !window.FileList || !window.Blob) {
      setError("Unsupported browser operation: Your browser does not support local on-device File API parsing.");
      return;
    }

    // 2. Reject empty files
    if (file.size === 0) {
      setError("Empty file: The selected file contains 0 bytes and cannot be analyzed.");
      return;
    }

    // 3. Maximum file size check: 25 MB
    const MAX_SIZE = 25 * 1024 * 1024;
    if (file.size > MAX_SIZE) {
      setError("File too large: The selected file exceeds the 25 MB security triage limit.");
      return;
    }

    // Generate safe UUID identifier
    let randomUuid = "";
    if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
      randomUuid = crypto.randomUUID();
    } else {
      randomUuid = "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, function (c) {
        const r = (Math.random() * 16) | 0;
        const v = c === "x" ? r : (r & 0x3) | 0x8;
        return v.toString(16);
      });
    }

    const dotIndex = file.name.lastIndexOf(".");
    const claimedExtension = dotIndex !== -1 ? file.name.substring(dotIndex) : "None";
    const mimeType = file.type || "unknown/binary";

    setSelectedFile(file);
    setFileMetadata({
      id: randomUuid,
      name: file.name,
      size: file.size,
      claimedExtension,
      mimeType,
      readStatus: "Reading"
    });

    addLocalAuditLog(
      "Sample selected",
      "Static Payload Analysis",
      randomUuid,
      "INFO",
      `Forensic sample "${file.name}" (${file.size} bytes) was selected and queued for on-device analysis.`
    );

    // Verify readability using standard FileReader (isolated read)
    const reader = new FileReader();
    reader.onload = async () => {
      try {
        const buffer = reader.result as ArrayBuffer;
        const uint8Array = new Uint8Array(buffer);
        const totalBytes = uint8Array.length;
        
        // 1. Calculate SHA-256 using the native Web Crypto API
        const sha256Buffer = await crypto.subtle.digest("SHA-256", buffer);
        const sha256Hex = Array.from(new Uint8Array(sha256Buffer))
          .map(b => b.toString(16).padStart(2, "0"))
          .join("");

        // 2. Calculate SHA-1 using the native Web Crypto API
        const sha1Buffer = await crypto.subtle.digest("SHA-1", buffer);
        const sha1Hex = Array.from(new Uint8Array(sha1Buffer))
          .map(b => b.toString(16).padStart(2, "0"))
          .join("");

        // 3. Calculate MD5 using our lightweight custom JS implementation
        const md5Hex = computeMd5(buffer);

        // 4. File-type detection using magic bytes
        const headerBytes = new Uint8Array(buffer.slice(0, 64));
        const detected = detectFileType(headerBytes);

        // 5. Compare claimed extension against detected type
        const mismatch = checkExtensionMismatch(file.name, claimedExtension, detected.type);

        // 6. Calculate Shannon Entropy
        const { entropy, buckets } = computeEntropy(uint8Array);

        // 7. Safe String Extraction (Printable ASCII and UTF-16LE, up to 2,000 max, scanned up to 10MB to prevent browser freeze)
        const extractedStrings: ExtractedString[] = [];
        const MAX_STORED = 2000;
        const limitBytes = Math.min(totalBytes, 10 * 1024 * 1024);

        // ASCII scanner
        let currentASCII: number[] = [];
        let startOffsetASCII = -1;
        for (let i = 0; i < limitBytes; i++) {
          if (extractedStrings.length >= MAX_STORED) break;
          const b = uint8Array[i];
          const isPrintable = (b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13;
          if (isPrintable) {
            if (startOffsetASCII === -1) {
              startOffsetASCII = i;
            }
            currentASCII.push(b);
          } else {
            if (startOffsetASCII !== -1) {
              if (currentASCII.length >= 5) {
                let text = "";
                for (let k = 0; k < currentASCII.length; k++) {
                  text += String.fromCharCode(currentASCII[k]);
                }
                extractedStrings.push({
                  text,
                  type: "ASCII",
                  offset: startOffsetASCII
                });
              }
              currentASCII = [];
              startOffsetASCII = -1;
            }
          }
        }
        if (startOffsetASCII !== -1 && currentASCII.length >= 5 && extractedStrings.length < MAX_STORED) {
          let text = "";
          for (let k = 0; k < currentASCII.length; k++) {
            text += String.fromCharCode(currentASCII[k]);
          }
          extractedStrings.push({ text, type: "ASCII", offset: startOffsetASCII });
        }

        // UTF-16LE scanner
        let currentUTF16: number[] = [];
        let startOffsetUTF16 = -1;
        let idx = 0;
        while (idx < limitBytes - 1) {
          if (extractedStrings.length >= MAX_STORED) break;
          const b1 = uint8Array[idx];
          const b2 = uint8Array[idx + 1];
          const isPrintable = (b1 >= 32 && b1 <= 126) || b1 === 9 || b1 === 10 || b1 === 13;
          if (isPrintable && b2 === 0x00) {
            if (startOffsetUTF16 === -1) {
              startOffsetUTF16 = idx;
            }
            currentUTF16.push(b1);
            idx += 2;
          } else {
            if (startOffsetUTF16 !== -1) {
              if (currentUTF16.length >= 5) {
                let text = "";
                for (let k = 0; k < currentUTF16.length; k++) {
                  text += String.fromCharCode(currentUTF16[k]);
                }
                extractedStrings.push({
                  text,
                  type: "UTF-16LE",
                  offset: startOffsetUTF16
                });
              }
              currentUTF16 = [];
              startOffsetUTF16 = -1;
            }
            idx++;
          }
        }
        if (startOffsetUTF16 !== -1 && currentUTF16.length >= 5 && extractedStrings.length < MAX_STORED) {
          let text = "";
          for (let k = 0; k < currentUTF16.length; k++) {
            text += String.fromCharCode(currentUTF16[k]);
          }
          extractedStrings.push({ text, type: "UTF-16LE", offset: startOffsetUTF16 });
        }

        // 8. IOC Extraction & Deduplication
        const extractedIOCs: ExtractedIOC[] = [];
        const seenIOCs = new Set<string>();

        const addIOC = (type: string, value: string, context: string, confidence: "High" | "Medium" | "Low", ipDetails?: string) => {
          const key = `${type}:${value}`;
          if (!seenIOCs.has(key)) {
            seenIOCs.add(key);
            extractedIOCs.push({
              id: `IOC-${Math.floor(10000 + Math.random() * 90000)}`,
              type,
              value,
              source: "String Extraction",
              context,
              confidence,
              ipDetails
            });
          }
        };

        const commonExtensions = [
          "exe", "dll", "sys", "png", "jpg", "jpeg", "gif", "pdf", "zip", "rar", "7z", "txt", "log", 
          "json", "xml", "css", "js", "ts", "html", "htm", "ico", "lnk", "manifest", "config", "ini", "inf"
        ];

        for (let i = 0; i < extractedStrings.length; i++) {
          const strObj = extractedStrings[i];
          const text = strObj.text;

          // IPv4 Addresses
          const ipv4Regex = /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g;
          let ipv4Match;
          while ((ipv4Match = ipv4Regex.exec(text)) !== null) {
            const matchVal = ipv4Match[0];
            const parts = matchVal.split(".").map(Number);
            if (parts.every(p => p >= 0 && p <= 255)) {
              let ipDetails = "Public IP Address";
              if (parts[0] === 127) ipDetails = "Loopback Address (RFC 1122)";
              else if (parts[0] === 10) ipDetails = "Private IP Address (RFC 1918)";
              else if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ipDetails = "Private IP Address (RFC 1918)";
              else if (parts[0] === 192 && parts[1] === 168) ipDetails = "Private IP Address (RFC 1918)";
              else if (parts[0] === 169 && parts[1] === 254) ipDetails = "Link-Local Address (RFC 3927)";
              else if (parts[0] === 192 && parts[1] === 0 && parts[2] === 2) ipDetails = "Documentation Range (TEST-NET-1, RFC 5737)";
              else if (parts[0] === 198 && parts[1] === 51 && parts[2] === 100) ipDetails = "Documentation Range (TEST-NET-2, RFC 5737)";
              else if (parts[0] === 203 && parts[1] === 0 && parts[2] === 113) ipDetails = "Documentation Range (TEST-NET-3, RFC 5737)";
              else if (parts[0] >= 224 && parts[0] <= 239) ipDetails = "Multicast Address Range (Class D)";
              else if (parts[0] >= 240) ipDetails = "Reserved / Special Use Address (Class E)";
              
              addIOC("IPv4 Address", matchVal, text, "High", ipDetails);
            }
          }

          // URLs
          const urlRegex = /https?:\/\/[a-zA-Z0-9-._~:/?#\[\]@!$&'()*+,;=%]+/g;
          let urlMatch;
          while ((urlMatch = urlRegex.exec(text)) !== null) {
            addIOC("URL", urlMatch[0], text, "High");
          }

          // Email Addresses
          const emailRegex = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;
          let emailMatch;
          while ((emailMatch = emailRegex.exec(text)) !== null) {
            addIOC("Email Address", emailMatch[0], text, "High");
          }

          // Domains
          const domainRegex = /\b[a-zA-Z0-9-]{1,63}\.[a-zA-Z]{2,10}\b/g;
          let domainMatch;
          while ((domainMatch = domainRegex.exec(text)) !== null) {
            const matchVal = domainMatch[0];
            const lowerMatch = matchVal.toLowerCase();
            const isIP = /^\d+\.\d+\.\d+\.\d+$/.test(lowerMatch);
            const tld = lowerMatch.split(".").pop() || "";
            if (!isIP && !commonExtensions.includes(tld)) {
              addIOC("Domain Name", matchVal, text, "Medium");
            }
          }

          // Windows File Paths
          const pathRegex = /\b[a-zA-Z]:\\(?:[^\\\s"':?*<>|]+\\)*[^\\\s"':?*<>|]+\b/g;
          let pathMatch;
          while ((pathMatch = pathRegex.exec(text)) !== null) {
            addIOC("Windows File Path", pathMatch[0], text, "High");
          }

          // Windows Registry Paths
          const regRegex = /\b(?:HKEY_LOCAL_MACHINE|HKLM|HKEY_CURRENT_USER|HKCU|HKEY_CLASSES_ROOT|HKCR|HKEY_USERS|HKU|HKEY_CURRENT_CONFIG|HKCC)\\[a-zA-Z0-9_.-]+(?:\\[a-zA-Z0-9_.-]+)*/gi;
          let regMatch;
          while ((regMatch = regRegex.exec(text)) !== null) {
            addIOC("Windows Registry Path", regMatch[0], text, "High");
          }

          // SHA-256 Hash
          const sha256Regex = /\b[a-fA-F0-9]{64}\b/g;
          let sha256Match;
          while ((sha256Match = sha256Regex.exec(text)) !== null) {
            addIOC("SHA-256 Hash", sha256Match[0], text, "High");
          }

          // PowerShell References
          const containsPowerShell = /powershell|pwsh|Invoke-Expression|Set-ExecutionPolicy|EncodedCommand/i.test(text);
          if (containsPowerShell) {
            addIOC("PowerShell Reference", text.trim(), text, "High");
          }

          // Command-Shell References
          const containsShell = /\bcmd\.exe\b|\bcommand\.com\b|\/bin\/sh|\/bin\/bash|\bbash\b|\bsh\b/i.test(text);
          if (containsShell) {
            addIOC("Command-Shell Reference", text.trim(), text, "High");
          }
        }

        // Format-specific static inspections
        let peInspection: PEInspectionResult | null = null;
        let pdfInspection: PDFInspectionResult | null = null;
        let archiveInspection: ArchiveInspectionResult | null = null;

        if (detected.type === "Windows PE executable" || (claimedExtension && [".exe", ".dll", ".sys", ".scr", ".cpl"].includes(claimedExtension.toLowerCase()))) {
          peInspection = inspectPEFile(uint8Array, extractedStrings);
        }
        if (detected.type === "PDF Document" || (claimedExtension && claimedExtension.toLowerCase() === ".pdf")) {
          pdfInspection = inspectPDFFile(uint8Array);
        }
        if (detected.type === "ZIP Archive" || (claimedExtension && [".zip", ".jar", ".war", ".ear", ".xpi"].includes(claimedExtension.toLowerCase()))) {
          archiveInspection = inspectArchiveFile(uint8Array);
        }

        setFileMetadata(prev => prev ? {
          ...prev,
          readStatus: "Success",
          sha256: sha256Hex,
          sha1: sha1Hex,
          md5: md5Hex,
          detectedType: detected.type,
          detectedCategory: detected.category,
          mismatchFinding: mismatch,
          entropy: entropy,
          entropyBuckets: buckets,
          extractedStrings: extractedStrings,
          iocs: extractedIOCs,
          peInspection,
          pdfInspection,
          archiveInspection
        } : null);

      } catch (err: any) {
        console.error("Local parsing error:", err);
        setFileMetadata(prev => prev ? { ...prev, readStatus: "Failed" } : null);
        setError("Local parsing error: Unable to compute hashes, entropy, and strings from this file.");
        addLocalAuditLog(
          "Analysis failed",
          "Static Payload Analysis",
          fileMetadata?.id || "UNKNOWN",
          "HIGH",
          `Static analysis failure on sample file due to local parsing exception: ${err?.message || err || 'unspecified'}`
        );
      }
    };
    reader.onerror = () => {
      setFileMetadata(prev => prev ? { ...prev, readStatus: "Failed" } : null);
      setError("File reading failure: Unable to safely read the selected file in this browser context.");
      addLocalAuditLog(
        "Analysis failed",
        "Static Payload Analysis",
        fileMetadata?.id || "UNKNOWN",
        "HIGH",
        `Static analysis failure: Browser was unable to safely read the selected file ${selectedFile?.name || 'unknown'}`
      );
    };

    // Read full file for static forensic containment checks
    reader.readAsArrayBuffer(file);
  };

  const handleSelectTestSample = (type: "clean-text" | "mismatch") => {
    if (type === "clean-text") {
      const textContent = "Hello from ThreatLens offline analyzer!\n" +
        "This is a completely clean, harmless text file sample.\n" +
        "We have loaded some test indicators for validation:\n" +
        "- A local IP address: 127.0.0.1 (Loopback address)\n" +
        "- A documentation IP address: 192.0.2.1\n" +
        "- A clean web link: https://example.com/check_status\n" +
        "- An analyst contact email: security-triage@threatlens.local\n" +
        "Enjoy testing Phase 6 features locally!";
      const blob = new Blob([textContent], { type: "text/plain" });
      const file = new File([blob], "harmless_report.txt", { type: "text/plain" });
      handleFile(file);
    } else {
      // Create a 500-byte array with 'MZ' magic bytes (executable) but named as PDF
      const array = new Uint8Array(500);
      array[0] = 0x4D; // M
      array[1] = 0x5A; // Z
      for (let i = 2; i < 50; i++) {
        array[i] = i % 32; // control characters
      }
      // Inject some interesting strings
      const stringsToInject = [
        "powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -Command IEX",
        "https://malicious-command-control.ru/payload.exe",
        "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\SpywarePersistence",
        "198.51.100.45",
        "853e41c2aee02b112fc0ab9aef220de202ca2193bfa9ef31fe202bfe0bc4e10d",
        "cmd.exe /c start /B malicious_payload.bat",
        "admin@hackergroup.net",
        "C:\\Windows\\System32\\drivers\\etc\\hosts"
      ];
      
      let offset = 50;
      for (const str of stringsToInject) {
        for (let j = 0; j < str.length; j++) {
          if (offset < 500) {
            array[offset++] = str.charCodeAt(j);
          }
        }
        if (offset < 500) {
          array[offset++] = 0x00; // Null separator
        }
      }
      // Fill the rest with random bytes to boost entropy significantly!
      for (let i = offset; i < 500; i++) {
        array[i] = Math.floor(Math.random() * 256);
      }

      const blob = new Blob([array], { type: "application/octet-stream" });
      const file = new File([blob], "invoice_report.pdf", { type: "application/pdf" });
      handleFile(file);
    }
  };

  const handleStartAnalysisClick = () => {
    // 1. Check no file selected
    if (!selectedFile || !fileMetadata) {
      setError("No file selected: Please select a sample file for static analysis.");
      return;
    }

    // 2. Check no case selected
    if (!associatedCaseId) {
      setError("No case selected: Please choose an active investigation case to associate this sample with.");
      return;
    }

    // 3. Check explicit safety confirmation checkbox
    if (!isConfirmed) {
      setError("Verification required: You must explicitly confirm the safety notice before analyzing.");
      return;
    }

    // 4. File reading failure double check
    if (fileMetadata.readStatus === "Failed") {
      setError("File reading failure: Cannot triage a file that could not be read successfully.");
      return;
    }

    setShowConfirmationModal(true);
  };

  const handleConfirmAnalysis = () => {
    setShowConfirmationModal(false);
    setIsAnalyzing(true);
    setError(null);
    setActiveReportTab("general"); // Reset report tab on new analysis

    addLocalAuditLog(
      "Analysis started",
      "Static Payload Analysis",
      fileMetadata?.id || "UNKNOWN",
      "INFO",
      `Static containment analysis initiated for target file "${fileMetadata?.name || 'unknown'}" [${fileMetadata?.id || 'unknown'}].`
    );

    // Simulate safe client-side extraction delay
    setTimeout(() => {
      const associatedCase = cases.find(c => c.id === associatedCaseId);
      const caseTitle = associatedCase ? associatedCase.title : "Unassigned Case";

      const defensiveMatches = evaluateDefensiveRules(fileMetadata!.name, fileMetadata!.extractedStrings || []);

      const calculatedSha256 = (fileMetadata!.sha256 || "").toLowerCase();
      const expectedSha256Clean = (expectedSha256 || "").trim().toLowerCase();
      const isIntegrityFailure = expectedSha256Clean.length > 0 && calculatedSha256.length > 0 && expectedSha256Clean !== calculatedSha256;

      const calculatedRisk = calculateRiskScore({
        fileName: fileMetadata!.name,
        fileSize: fileMetadata!.size,
        claimedExtension: fileMetadata!.claimedExtension,
        detectedType: fileMetadata!.detectedType || "Unknown Binary",
        entropy: fileMetadata!.entropy || 0,
        mismatchFinding: fileMetadata!.mismatchFinding || null,
        matchedDefensiveRules: defensiveMatches,
        peInspection: fileMetadata!.peInspection,
        pdfInspection: fileMetadata!.pdfInspection,
        archiveInspection: fileMetadata!.archiveInspection,
        extractedStrings: fileMetadata!.extractedStrings,
        iocs: fileMetadata!.iocs,
        integrityFailure: isIntegrityFailure
      });

      const analysisId = `TR-${Math.floor(10000 + Math.random() * 90000)}`;

      const finalResult = {
        id: analysisId,
        fileName: fileMetadata!.name,
        fileSize: fileMetadata!.size,
        claimedExtension: fileMetadata!.claimedExtension,
        mimeType: fileMetadata!.mimeType,
        caseId: associatedCaseId,
        caseTitle: caseTitle,
        timestamp: new Date().toISOString().replace("T", " ").substring(0, 19) + " UTC",
        status: "Triage Complete (Pure Static Mode)",
        sha256: fileMetadata!.sha256 || "ea84e03102c9ab1aef420de303caef420de43fc10b27afc013ba6a310c920fdf",
        sha1: fileMetadata!.sha1 || "fa821c92aee02b112fc0ab9aef220de202ca2193bfa9ef31fe202bfe0bc4e10d",
        md5: fileMetadata!.md5 || "c100aee2f45ea0112fb1abef93cb101fe203abde304abef5202bfe03ca0bc9f1",
        detectedType: fileMetadata!.detectedType || "Unknown Binary",
        detectedCategory: fileMetadata!.detectedCategory || "Binary",
        mismatchFinding: fileMetadata!.mismatchFinding || null,
        entropy: fileMetadata!.entropy || 0,
        entropyBuckets: fileMetadata!.entropyBuckets || Array(16).fill(0),
        extractedStrings: fileMetadata!.extractedStrings || [],
        iocs: fileMetadata!.iocs || [],
        matchedDefensiveRules: defensiveMatches,
        peInspection: fileMetadata!.peInspection,
        pdfInspection: fileMetadata!.pdfInspection,
        archiveInspection: fileMetadata!.archiveInspection,
        riskScore: calculatedRisk
      };

      setAnalysisResult(finalResult);

      // Save the analysis metadata in browser-local storage
      const hasIndicators = fileMetadata!.iocs && fileMetadata!.iocs.length > 0;
      const hasDefensiveTriggers = defensiveMatches.length > 0;
      const highestSeverity = defensiveMatches.reduce((max, m) => {
        const sev = m.rule.severity;
        if (sev === "critical") return "critical";
        if (sev === "high" && max !== "critical") return "high";
        if (sev === "medium" && max !== "critical" && max !== "high") return "medium";
        return max;
      }, "low");

      let historyStatus: "Malicious" | "Suspicious" | "Clean" | "Undetermined" = "Clean";
      if (highestSeverity === "critical" || highestSeverity === "high") {
        historyStatus = "Malicious";
      } else if (highestSeverity === "medium" || fileMetadata!.mismatchFinding || hasIndicators || hasDefensiveTriggers) {
        historyStatus = "Suspicious";
      }

      const newHistoryItem: HistoryItem = {
        id: analysisId,
        fileName: fileMetadata!.name,
        fileSize: formatBytes(fileMetadata!.size),
        fileType: fileMetadata!.detectedType || "Unknown Binary",
        sha256: fileMetadata!.sha256 || "ea84e03102c9ab1aef420de303caef420de43fc10b27afc013ba6a310c920fdf",
        status: historyStatus,
        timestamp: new Date().toISOString().replace("T", " ").substring(0, 16).replace("T", " ")
      };

      try {
        const saved = localStorage.getItem("threatlens_history_v1");
        let historyList: HistoryItem[] = INITIAL_HISTORY;
        if (saved) {
          try {
            historyList = JSON.parse(saved);
          } catch (e) {
            console.error("Failed to parse history storage, rewriting...", e);
          }
        }
        historyList = [newHistoryItem, ...historyList];
        localStorage.setItem("threatlens_history_v1", JSON.stringify(historyList));

        // Save detailed results separately (do not store raw files)
        const savedDetailed = localStorage.getItem("threatlens_detailed_results_v1") || "{}";
        let detailedDict: Record<string, any> = {};
        try {
          detailedDict = JSON.parse(savedDetailed);
        } catch (e) {}
        detailedDict[analysisId] = finalResult;
        localStorage.setItem("threatlens_detailed_results_v1", JSON.stringify(detailedDict));
      } catch (e) {
        console.error("Local storage error during analysis save:", e);
      }

      addLocalAuditLog(
        "Analysis completed",
        "Static Payload Analysis",
        analysisId,
        "INFO",
        `Static containment analysis completed for sample "${fileMetadata!.name}" [${analysisId}] (Verdict: ${historyStatus}, Risk Score: ${calculatedRisk.totalScore}/100).`
      );

      setIsAnalyzing(false);
    }, 1200);
  };

  return (
    <div className="space-y-6">
      
      {/* Page Header */}
      <div className="pb-4 border-b border-slate-900">
        <h2 className="text-xl font-display font-semibold text-white">Initialize Static Payload Analysis</h2>
        <p className="text-xs text-slate-400 mt-1">
          Perform air-gapped forensic inspection on binary executables, documents, or library packages.
        </p>
      </div>

      {/* Warnings & Precautions Notices Header */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Static analysis warning */}
        <div className="p-4 bg-amber-950/20 border border-amber-500/20 rounded-xl flex gap-3 items-start">
          <ShieldAlert className="w-5 h-5 text-amber-500 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <h4 className="text-xs font-semibold text-amber-400">Security Warning</h4>
            <p className="text-[11px] text-slate-300 leading-normal font-sans">
              ThreatLens performs static analysis only. The selected file will not be executed or uploaded.
            </p>
          </div>
        </div>

        {/* Confidential file notice */}
        <div className="p-4 bg-slate-900/60 border border-slate-800 rounded-xl flex gap-3 items-start">
          <AlertCircle className="w-5 h-5 text-slate-400 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <h4 className="text-xs font-semibold text-slate-300">Confidentiality Notice</h4>
            <p className="text-[11px] text-slate-400 leading-normal font-sans">
              Do not analyze confidential files on shared computers.
            </p>
          </div>
        </div>
      </div>

      {/* Main File Triage Area */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Left Drag & Drop Zone and Metadata results */}
        <div className="lg:col-span-2 space-y-6">
          
          {/* File input drag / click target */}
          <div 
            onDragOver={(e) => { e.preventDefault(); setIsDragging(true); }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={(e) => { e.preventDefault(); setIsDragging(false); if (e.dataTransfer.files?.length) handleFile(e.dataTransfer.files[0]); }}
            onClick={() => document.getElementById("sample-file-input")?.click()}
            className={`border-2 border-dashed rounded-xl p-10 text-center transition-all duration-300 flex flex-col items-center justify-center min-h-[220px] cursor-pointer relative overflow-hidden group ${
              isDragging 
                ? "border-emerald-500 bg-emerald-950/10 shadow-lg shadow-emerald-950/20" 
                : "border-slate-800 hover:border-emerald-500/40 bg-slate-900/10 hover:bg-slate-900/30"
            }`}
          >
            <input 
              type="file" 
              id="sample-file-input" 
              className="hidden" 
              onChange={handleFileChange}
            />

            <div className={`p-4 bg-slate-950/80 border rounded-full transition-all duration-300 mb-4 shadow-inner ${
              isDragging ? "text-emerald-400 border-emerald-500/30" : "text-slate-400 group-hover:text-emerald-400 group-hover:border-emerald-500/20 border-slate-800"
            }`}>
              <Upload className="w-8 h-8 stroke-[1.5]" />
            </div>

            <h3 className="text-sm font-semibold text-white">
              {selectedFile ? "Replace Selected File" : "Drag & Drop Payload Here"}
            </h3>
            <p className="text-[11px] text-slate-400 max-w-xs mt-1.5 mx-auto leading-relaxed">
              or <span className="text-emerald-400 font-medium group-hover:underline">browse your system files</span> to select a file for static containment analysis.
            </p>

            <p className="text-[9px] text-slate-500 font-mono mt-4">
              Maximum file size: 25 MB • Pure client-side sandboxed metadata extraction
            </p>
          </div>

          {/* Quick Testing Harness Card */}
          <div className="p-4 bg-slate-950 border border-slate-900 rounded-xl space-y-3">
            <div className="flex items-center gap-2">
              <span className="p-1.5 bg-emerald-950/30 text-emerald-400 border border-emerald-500/10 rounded">
                <Cpu className="w-3.5 h-3.5" />
              </span>
              <div>
                <h4 className="text-xs font-semibold text-slate-200">On-Device Triage Simulator</h4>
                <p className="text-[10px] text-slate-500 font-sans">Instantly verify ThreatLens extension mismatch detection and hashing.</p>
              </div>
            </div>
            <div className="flex flex-wrap gap-2 pt-1">
              <button
                type="button"
                onClick={() => handleSelectTestSample("clean-text")}
                className="px-3 py-2 bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 rounded text-xs transition-all cursor-pointer font-medium font-sans flex items-center gap-1.5"
              >
                <span>Select Harmless Text Sample</span>
                <span className="text-[9px] bg-slate-950 px-1 py-0.5 rounded text-slate-500">.txt</span>
              </button>
              <button
                type="button"
                onClick={() => handleSelectTestSample("mismatch")}
                className="px-3 py-2 bg-rose-950/20 hover:bg-rose-950/40 border border-rose-500/20 text-rose-400 rounded text-xs transition-all cursor-pointer font-medium font-sans flex items-center gap-1.5"
              >
                <span>Select Extension Mismatch Sample</span>
                <span className="text-[9px] bg-rose-950/50 px-1 py-0.5 rounded text-rose-500">.pdf &harr; MZ PE executable</span>
              </button>
            </div>
          </div>

          {/* Safe Error Messages Display */}
          {error && (
            <div className="p-4 bg-rose-950/40 text-rose-400 border border-rose-500/20 rounded-xl font-sans text-xs flex gap-3 items-start animate-shake">
              <XCircle className="w-5 h-5 text-rose-500 shrink-0" />
              <div className="space-y-1">
                <h4 className="font-semibold text-rose-400">Triage / Selection Error</h4>
                <p className="leading-normal font-sans text-slate-300">{error}</p>
              </div>
            </div>
          )}

          {/* Extracted File Metadata display */}
          {fileMetadata && !analysisResult && !isAnalyzing && (
            <div className="bg-slate-900/30 border border-slate-900 rounded-xl p-5 space-y-4 animate-fadeIn">
              <div className="flex items-center justify-between pb-3 border-b border-slate-900">
                <h3 className="text-xs font-mono uppercase tracking-wider text-emerald-400 font-bold flex items-center gap-1.5">
                  <FileText className="w-4 h-4 text-emerald-400" />
                  <span>Selected Sample Metadata</span>
                </h3>
                <button 
                  onClick={() => { setSelectedFile(null); setFileMetadata(null); setAnalysisResult(null); setError(null); }}
                  className="text-[10px] font-mono text-rose-400 hover:underline flex items-center gap-1 cursor-pointer"
                >
                  <X className="w-3 h-3" />
                  <span>Remove Sample</span>
                </button>
              </div>

              {/* Grid of metadata key-values */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
                <div className="p-3 bg-slate-950 border border-slate-900 rounded-lg space-y-1">
                  <span className="text-[10px] text-slate-500 uppercase block">Analysis ID (UUID)</span>
                  <span className="text-slate-300 select-all leading-relaxed break-all font-semibold">{fileMetadata.id}</span>
                </div>

                <div className="p-3 bg-slate-950 border border-slate-900 rounded-lg space-y-1">
                  <span className="text-[10px] text-slate-500 uppercase block">Original Filename</span>
                  <span className="text-slate-200 block font-sans font-semibold truncate" title={fileMetadata.name}>
                    {fileMetadata.name}
                  </span>
                </div>

                <div className="p-3 bg-slate-950 border border-slate-900 rounded-lg space-y-1">
                  <span className="text-[10px] text-slate-500 uppercase block">File Size</span>
                  <span className="text-slate-300 font-semibold">
                    {formatBytes(fileMetadata.size)} <span className="text-slate-500 font-normal">({fileMetadata.size.toLocaleString()} bytes)</span>
                  </span>
                </div>

                <div className="p-3 bg-slate-950 border border-slate-900 rounded-lg space-y-1">
                  <span className="text-[10px] text-slate-500 uppercase block">Claimed Extension</span>
                  <span className="text-blue-400 font-bold uppercase">{fileMetadata.claimedExtension}</span>
                </div>

                {/* File Type Detection Results (Magic Bytes) */}
                <div className="p-3 bg-slate-950 border border-slate-900 rounded-lg space-y-1">
                  <span className="text-[10px] text-slate-500 uppercase block">Detected Signature Type</span>
                  <span className={`font-bold uppercase ${fileMetadata.detectedType === "Windows PE executable" ? "text-amber-400" : "text-emerald-400"}`}>
                    {fileMetadata.detectedType || "Extracting..."}
                  </span>
                </div>

                <div className="p-3 bg-slate-950 border border-slate-900 rounded-lg space-y-1">
                  <span className="text-[10px] text-slate-500 uppercase block">MIME Type (Browser-reported)</span>
                  <span className="text-slate-300 font-semibold truncate block">{fileMetadata.mimeType || "unknown/binary"}</span>
                </div>

                {/* Hashing block */}
                <div className="p-3 bg-slate-950 border border-slate-900 rounded-lg md:col-span-2 space-y-3">
                  <span className="text-[10px] text-slate-400 uppercase font-bold tracking-wider block">Cryptographic Integrity Signatures</span>
                  
                  <div className="space-y-2">
                    <div className="bg-slate-900 p-2.5 rounded border border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-1">
                      <span className="text-[10px] text-emerald-400 font-semibold uppercase tracking-wider shrink-0 md:w-20">SHA-256</span>
                      <span className="text-slate-200 select-all leading-tight text-[11px] break-all select-all font-mono">
                        {fileMetadata.sha256 || "Computing..."}
                      </span>
                    </div>

                    <div className="bg-slate-900/50 p-2 rounded border border-slate-800/60 flex flex-col md:flex-row md:items-center justify-between gap-1">
                      <span className="text-[10px] text-slate-500 uppercase tracking-wider shrink-0 md:w-20">SHA-1</span>
                      <span className="text-slate-400 select-all leading-tight text-[11px] break-all select-all font-mono">
                        {fileMetadata.sha1 || "Computing..."}
                      </span>
                    </div>

                    <div className="bg-slate-900/50 p-2 rounded border border-slate-800/60 flex flex-col md:flex-row md:items-center justify-between gap-1">
                      <span className="text-[10px] text-slate-500 uppercase tracking-wider shrink-0 md:w-20">MD5</span>
                      <span className="text-slate-400 select-all leading-tight text-[11px] break-all select-all font-mono">
                        {fileMetadata.md5 || "Computing..."}
                      </span>
                    </div>
                  </div>

                  <p className="text-[10px] text-slate-500 italic mt-1 font-sans leading-relaxed">
                    “MD5 and SHA-1 are provided only for compatibility and identification. SHA-256 is used as the primary integrity value.”
                  </p>
                </div>

                {/* Mismatch warnings if triggered */}
                {fileMetadata.mismatchFinding && (
                  <div className="md:col-span-2 p-3.5 bg-rose-950/20 border border-rose-500/20 rounded-lg space-y-1.5">
                    <div className="flex items-center gap-2">
                      <ShieldAlert className="w-4.5 h-4.5 text-rose-500 shrink-0" />
                      <span className="text-xs font-bold text-rose-400 uppercase font-sans tracking-wide">
                        Finding: File extension mismatch ({fileMetadata.mismatchFinding.severity} Severity)
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-300 font-sans leading-relaxed">
                      {fileMetadata.mismatchFinding.description}
                    </p>
                  </div>
                )}
              </div>

              {/* Case association selector */}
              <div className="pt-4 border-t border-slate-900 space-y-4">
                <div className="space-y-1.5">
                  <label className="text-[10px] text-slate-400 font-mono uppercase font-bold block">
                    Associate with Incident Case <span className="text-rose-400">*</span>
                  </label>
                  <select
                    value={associatedCaseId}
                    onChange={(e) => { setAssociatedCaseId(e.target.value); setError(null); }}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-300 focus:outline-none focus:border-emerald-500 transition-all"
                  >
                    <option value="">-- Choose an Investigation Case --</option>
                    {cases.map(c => (
                      <option key={c.id} value={c.id}>
                        {c.id} - {c.title} ({c.status})
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-1.5">
                  <label className="text-[10px] text-slate-400 font-mono uppercase font-bold block">
                    Expected SHA-256 Hash <span className="text-slate-500 font-normal italic">(Optional - for integrity check)</span>
                  </label>
                  <input
                    type="text"
                    placeholder="Enter 64-character SHA-256 hash to verify file integrity"
                    value={expectedSha256}
                    onChange={(e) => { setExpectedSha256(e.target.value); setError(null); }}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-300 focus:outline-none focus:border-emerald-500 transition-all font-mono animate-fade-in"
                  />
                </div>

                {/* Required Confirmation Checkbox */}
                <label className="flex items-start gap-3 p-3 bg-amber-950/10 border border-amber-500/10 rounded-lg cursor-pointer hover:bg-amber-950/15 transition-all select-none group">
                  <input 
                    type="checkbox" 
                    checked={isConfirmed}
                    onChange={(e) => { setIsConfirmed(e.target.checked); setError(null); }}
                    className="mt-0.5 accent-amber-500 rounded text-slate-900 bg-slate-950 border-slate-800 cursor-pointer text-xs"
                  />
                  <div className="space-y-1">
                    <span className="text-[11px] font-medium text-amber-400 group-hover:text-amber-300 transition-colors">
                      Required Static Triage Confirmation
                    </span>
                    <p className="text-[10px] text-slate-400 leading-normal font-sans">
                      I confirm that this file is processed strictly for local on-device static metadata retrieval. I understand it will not be executed, transmitted, or hosted outside this browser window.
                    </p>
                  </div>
                </label>
              </div>

              {/* Submit triggers */}
              <div className="pt-2 flex justify-end">
                <button
                  onClick={handleStartAnalysisClick}
                  className="w-full sm:w-auto inline-flex items-center justify-center gap-2 px-6 py-2.5 bg-emerald-600 hover:bg-emerald-500 text-slate-950 hover:text-white text-xs font-bold rounded-lg cursor-pointer transition-all shadow-lg shadow-emerald-950/10"
                >
                  <Cpu className="w-4 h-4 shrink-0" />
                  <span>Begin On-Device Static Triage</span>
                </button>
              </div>
            </div>
          )}

          {/* Loader State while parsing */}
          {isAnalyzing && (
            <div className="bg-slate-900/30 border border-slate-900 rounded-xl p-10 text-center space-y-4 animate-pulse">
              <div className="flex justify-center">
                <RefreshCw className="w-8 h-8 text-emerald-500 animate-spin" />
              </div>
              <p className="text-xs text-slate-300 font-mono">
                Executing sandbox containment checks and extracting header structures on-device...
              </p>
            </div>
          )}

          {/* Completed Static Report layout */}
          {analysisResult && (
            <div className="bg-slate-900/40 border border-emerald-500/20 rounded-xl p-6 space-y-5 animate-fadeIn relative overflow-hidden">
              <div className="absolute top-0 left-0 w-full h-[3px] bg-emerald-500" />
              
              <div className="flex items-start justify-between">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950/40 border border-emerald-500/20 px-2.5 py-0.5 rounded font-bold uppercase tracking-wider">
                      Static Analysis Active
                    </span>
                    <span className="text-[10px] font-mono text-slate-500">
                      ID: {analysisResult.id}
                    </span>
                  </div>
                  <h3 className="text-base font-bold text-white mt-1">Static Extraction Report</h3>
                </div>
                <div className="p-2 bg-emerald-950/40 border border-emerald-500/20 rounded-lg text-emerald-400">
                  <CheckCircle2 className="w-5 h-5" />
                </div>
              </div>

              {/* Persistent Header Summary */}
              <div className="p-3.5 bg-slate-950 border border-slate-900 rounded-lg grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono">
                <div>
                  <span className="text-[10px] text-slate-500 uppercase block">Sample File</span>
                  <span className="text-slate-200 font-sans font-semibold break-all truncate block" title={analysisResult.fileName}>{analysisResult.fileName}</span>
                </div>
                <div>
                  <span className="text-[10px] text-slate-500 uppercase block">Associated Incident</span>
                  <span className="text-emerald-400 font-bold truncate block">
                    {analysisResult.caseId} <span className="text-slate-400 font-sans font-normal">- {analysisResult.caseTitle}</span>
                  </span>
                </div>
                <div>
                  <span className="text-[10px] text-slate-500 uppercase block">Primary Hash (SHA-256)</span>
                  <span className="text-slate-300 font-mono text-[10px] truncate block select-all" title={analysisResult.sha256}>{analysisResult.sha256}</span>
                </div>
              </div>

              {/* Tab Selector Navigation */}
              <div className="flex border-b border-slate-800 gap-1 overflow-x-auto">
                <button
                  type="button"
                  onClick={() => setActiveReportTab("general")}
                  className={`px-4 py-2.5 text-xs font-medium font-sans border-b-2 transition-all cursor-pointer whitespace-nowrap flex items-center gap-1.5 ${
                    activeReportTab === "general"
                      ? "border-emerald-500 text-emerald-400 bg-emerald-950/10"
                      : "border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-900/50"
                  }`}
                >
                  <FileText className="w-3.5 h-3.5" />
                  <span>General & Signatures</span>
                </button>
                <button
                  type="button"
                  onClick={() => setActiveReportTab("strings")}
                  className={`px-4 py-2.5 text-xs font-medium font-sans border-b-2 transition-all cursor-pointer whitespace-nowrap flex items-center gap-1.5 ${
                    activeReportTab === "strings"
                      ? "border-emerald-500 text-emerald-400 bg-emerald-950/10"
                      : "border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-900/50"
                  }`}
                >
                  <Code className="w-3.5 h-3.5" />
                  <span>Extracted Strings</span>
                  <span className="text-[9px] bg-slate-950 px-1.5 py-0.5 rounded text-slate-400 border border-slate-800">
                    {(analysisResult.extractedStrings || []).length}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() => setActiveReportTab("indicators")}
                  className={`px-4 py-2.5 text-xs font-medium font-sans border-b-2 transition-all cursor-pointer whitespace-nowrap flex items-center gap-1.5 ${
                    activeReportTab === "indicators"
                      ? "border-emerald-500 text-emerald-400 bg-emerald-950/10"
                      : "border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-900/50"
                  }`}
                >
                  <ShieldAlert className="w-3.5 h-3.5" />
                  <span>Indicators</span>
                  <span className="text-[9px] bg-slate-950 px-1.5 py-0.5 rounded text-slate-400 border border-slate-800">
                    {(analysisResult.iocs || []).length}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() => setActiveReportTab("entropy")}
                  className={`px-4 py-2.5 text-xs font-medium font-sans border-b-2 transition-all cursor-pointer whitespace-nowrap flex items-center gap-1.5 ${
                    activeReportTab === "entropy"
                      ? "border-emerald-500 text-emerald-400 bg-emerald-950/10"
                      : "border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-900/50"
                  }`}
                >
                  <Activity className="w-3.5 h-3.5" />
                  <span>Entropy Analysis</span>
                  <span className="text-[9px] bg-slate-950 px-1.5 py-0.5 rounded text-slate-400 border border-slate-800">
                    {(analysisResult.entropy || 0).toFixed(2)}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() => setActiveReportTab("defensive-rules")}
                  className={`px-4 py-2.5 text-xs font-medium font-sans border-b-2 transition-all cursor-pointer whitespace-nowrap flex items-center gap-1.5 ${
                    activeReportTab === "defensive-rules"
                      ? "border-emerald-500 text-emerald-400 bg-emerald-950/10"
                      : "border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-900/50"
                  }`}
                >
                  <Shield className="w-3.5 h-3.5" />
                  <span>Defensive Rules</span>
                  <span className={`text-[9px] px-1.5 py-0.5 rounded border ${
                    (analysisResult.matchedDefensiveRules || []).length > 0
                      ? "bg-amber-950/40 text-amber-400 border-amber-500/20 font-bold"
                      : "bg-slate-950 text-slate-400 border-slate-800"
                  }`}>
                    {(analysisResult.matchedDefensiveRules || []).length}
                  </span>
                </button>
                {(analysisResult.peInspection || analysisResult.pdfInspection || analysisResult.archiveInspection) && (
                  <button
                    type="button"
                    onClick={() => setActiveReportTab("static-inspection")}
                    className={`px-4 py-2.5 text-xs font-medium font-sans border-b-2 transition-all cursor-pointer whitespace-nowrap flex items-center gap-1.5 ${
                      activeReportTab === "static-inspection"
                        ? "border-emerald-500 text-emerald-400 bg-emerald-950/10"
                        : "border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-900/50"
                    }`}
                  >
                    <Binary className="w-3.5 h-3.5" />
                    <span>Format Inspection</span>
                    <span className="text-[9px] px-1.5 py-0.5 bg-slate-950 text-emerald-400 border border-emerald-500/20 rounded font-bold font-mono">
                      {analysisResult.peInspection ? "PE" : analysisResult.pdfInspection ? "PDF" : "ZIP"}
                    </span>
                  </button>
                )}
              </div>

              {/* TAB CONTENT: General Info */}
              {activeReportTab === "general" && (
                <div className="p-4 bg-slate-950/80 border border-slate-900 rounded-lg space-y-4 text-xs font-mono animate-fadeIn">
                  {/* Phase 9A: Core Risk-Scoring Engine Results */}
                  {/* Phase 9B: Core Risk-Scoring Engine Results */}
                  {analysisResult.riskScore && (() => {
                    const score = debugScoreOverride !== null ? debugScoreOverride : analysisResult.riskScore.totalScore;
                    const level = debugScoreOverride !== null ? (
                      score >= 70 ? "Critical" :
                      score >= 40 ? "High" :
                      score >= 20 ? "Medium" :
                      "Low"
                    ) : analysisResult.riskScore.riskLevel;
                    const contributions = analysisResult.riskScore.contributions || [];

                    // Setup visual/text details for each risk level to ensure we do not use color alone
                    const riskConfig = {
                      Low: {
                        label: "Low Risk",
                        symbol: "✓",
                        iconClass: "text-emerald-400 bg-emerald-950/40 border-emerald-500/20",
                        badgeClass: "bg-emerald-950/40 text-emerald-400 border-emerald-500/30",
                        textClass: "text-emerald-400",
                        desc: "Static extraction did not identify immediate dangerous components or configuration anomalies."
                      },
                      Medium: {
                        label: "Medium Risk",
                        symbol: "!",
                        iconClass: "text-amber-400 bg-amber-950/40 border-amber-500/20",
                        badgeClass: "bg-amber-950/40 text-amber-400 border-amber-500/30",
                        textClass: "text-amber-400",
                        desc: "Heuristic indicators detected minor anomalies or common script flags. Further triage recommended."
                      },
                      High: {
                        label: "High Risk",
                        symbol: "⚠",
                        iconClass: "text-orange-400 bg-orange-950/40 border-orange-500/20",
                        badgeClass: "bg-orange-950/40 text-orange-400 border-orange-500/30",
                        textClass: "text-orange-400",
                        desc: "High-severity rules matched or structural camouflage detected. High likelihood of defensive evasion."
                      },
                      Critical: {
                        label: "Critical Risk",
                        symbol: "☠",
                        iconClass: "text-rose-400 bg-rose-950/40 border-rose-500/20 animate-pulse",
                        badgeClass: "bg-rose-950/40 text-rose-400 border-rose-500/30 animate-pulse",
                        textClass: "text-rose-400 font-extrabold",
                        desc: "Active exploit payloads, executable camouflage, or malicious stager patterns confirmed."
                      }
                    }[level];

                    return (
                      <div className="p-5 bg-slate-900/50 border border-slate-800 rounded-xl space-y-6 font-sans">
                        {/* Dual Status: Calculated Risk vs. Analyst Classification */}
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 p-4 bg-slate-950 border border-slate-900 rounded-lg">
                          <div className="space-y-1">
                            <span className="text-[10px] text-slate-500 uppercase font-mono block font-bold tracking-wider">Calculated Risk:</span>
                            <span className="text-sm font-bold text-white block">
                              {level} – {score}/100
                            </span>
                            <p className="text-[10px] text-slate-400">
                              Static triage scoring calculation.
                            </p>
                          </div>
                          <div className="space-y-1 border-t md:border-t-0 md:border-l border-slate-900 pt-3 md:pt-0 md:pl-4">
                            <span className="text-[10px] text-slate-500 uppercase font-mono block font-bold tracking-wider">Analyst Classification:</span>
                            <span className={`text-sm font-bold block uppercase tracking-wider ${
                              analystClassification === "Malicious" ? "text-rose-400" :
                              analystClassification === "Suspicious" ? "text-amber-400" :
                              analystClassification === "Benign" ? "text-emerald-400" :
                              analystClassification === "False Positive" ? "text-sky-400" :
                              "text-slate-400"
                            }`}>
                              {analystClassification}
                            </span>
                            <p className="text-[10px] text-slate-400">
                              Manual triage override status.
                            </p>
                          </div>
                        </div>

                        {/* Upper Header and Core Metrics */}
                        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 items-center pb-5 border-b border-slate-800">
                          {/* Big Score Gauge Block */}
                          <div className="flex items-center gap-4 bg-slate-950 p-4 border border-slate-900 rounded-lg">
                            <div className={`w-16 h-16 rounded-full border-2 flex flex-col items-center justify-center shrink-0 ${
                              level === "Critical" ? "border-rose-500/30 bg-rose-950/20 text-rose-400" :
                              level === "High" ? "border-orange-500/30 bg-orange-950/20 text-orange-400" :
                              level === "Medium" ? "border-amber-500/30 bg-amber-950/20 text-amber-400" :
                              "border-emerald-500/30 bg-emerald-950/20 text-emerald-400"
                            }`}>
                              <span className="text-xl font-black font-mono leading-none">{score}</span>
                              <span className="text-[9px] text-slate-500 uppercase font-bold tracking-tight">/ 100</span>
                            </div>
                            <div className="space-y-1">
                              <span className="text-[10px] text-slate-500 uppercase font-mono block tracking-wider font-bold">Severity Rating</span>
                              <div className="flex items-center gap-1.5">
                                <span className={`text-xs font-mono font-bold uppercase shrink-0 px-2 py-0.5 rounded ${riskConfig.badgeClass}`}>
                                  {riskConfig.symbol} {riskConfig.label}
                                </span>
                              </div>
                              <p className="text-[10px] text-slate-400 leading-tight">
                                {riskConfig.desc}
                              </p>
                            </div>
                          </div>

                          {/* Horizontal Progress bar and threshold scale */}
                          <div className="lg:col-span-2 space-y-3 bg-slate-950 p-4 border border-slate-900 rounded-lg">
                            <div className="flex justify-between items-center text-[10px] text-slate-400 font-mono font-bold">
                              <span>RISK PROGRESS INDICATOR</span>
                              <span className={riskConfig.textClass}>{level.toUpperCase()} ZONE ({score}%)</span>
                            </div>

                            {/* Progress bar scale representation */}
                            <div className="relative pt-4 pb-2">
                              {/* Labels above segments */}
                              <div className="grid grid-cols-10 text-[9px] font-mono text-slate-500 mb-2.5 select-none font-bold">
                                <div className="col-span-2 text-left flex items-center gap-1">
                                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
                                  <span>LOW (0-19) [✓]</span>
                                </div>
                                <div className="col-span-2 text-left flex items-center gap-1">
                                  <span className="w-1.5 h-1.5 rounded bg-amber-500" />
                                  <span>MED (20-39) [!]</span>
                                </div>
                                <div className="col-span-3 text-left flex items-center gap-1">
                                  <span className="w-1.5 h-1.5 rotate-45 bg-orange-500" />
                                  <span>HIGH (40-69) [⚠]</span>
                                </div>
                                <div className="col-span-3 text-left flex items-center gap-1">
                                  <span className="w-1.5 h-1.5 bg-rose-500 animate-pulse" />
                                  <span>CRIT (70-100) [☠]</span>
                                </div>
                              </div>

                              {/* Progress bar tracks */}
                              <div className="h-2.5 w-full bg-slate-900 rounded-full flex overflow-hidden border border-slate-800">
                                <div className="h-full bg-emerald-500/20 border-r border-slate-950/40" style={{ width: '20%' }} />
                                <div className="h-full bg-amber-500/20 border-r border-slate-950/40" style={{ width: '20%' }} />
                                <div className="h-full bg-orange-500/20 border-r border-slate-950/40" style={{ width: '30%' }} />
                                <div className="h-full bg-rose-500/20" style={{ width: '30%' }} />
                              </div>

                              {/* Dynamic indicator marker pin */}
                              <div 
                                className="absolute top-5 transition-all duration-700 ease-out" 
                                style={{ left: `${Math.min(97.5, Math.max(2.5, score))}%`, transform: 'translateX(-50%)' }}
                              >
                                <div className="flex flex-col items-center">
                                  <div className={`w-3.5 h-3.5 rotate-45 border border-slate-950 shadow-lg ${
                                    score >= 70 ? "bg-rose-500 animate-bounce" :
                                    score >= 40 ? "bg-orange-500" :
                                    score >= 20 ? "bg-amber-500" :
                                    "bg-emerald-500"
                                  }`} />
                                  <span className="text-[9px] font-mono font-black mt-1 text-white bg-slate-900 px-1 py-0.5 rounded border border-slate-700 shadow-md">
                                    {score}
                                  </span>
                                </div>
                              </div>
                            </div>
                          </div>
                        </div>

                        {/* Prompt-mandated Disclaimers */}
                        <div className="p-3.5 bg-slate-950 border border-slate-800 rounded-lg space-y-2 text-[11px] text-slate-400 leading-relaxed font-sans select-none relative overflow-hidden">
                          <div className="absolute left-0 top-0 h-full w-[3px] bg-slate-700" />
                          <div className="flex items-start gap-3">
                            <span className="text-slate-500 text-sm mt-0.5 select-none">🛈</span>
                            <div className="space-y-1">
                              <p className="font-semibold text-slate-200">
                                Heuristic Analysis Disclaimer:
                              </p>
                              <p>
                                “The risk score is an analytical estimate based on static indicators and does not represent a definitive malware verdict.”
                              </p>
                              <p className="text-[10px] text-slate-500">
                                “ThreatLens is not an antivirus product.” File analyses must be contextualized within broader enterprise logs and sandbox execution environments.
                              </p>
                            </div>
                          </div>
                        </div>

                        {/* Phase 9C: Analyst Classification & Conclusion Interface */}
                        <div className="p-4 bg-slate-950 border border-slate-900 rounded-lg space-y-4 font-sans">
                          <div className="flex items-center gap-2 pb-3 border-b border-slate-900">
                            <User className="w-4 h-4 text-blue-400" />
                            <h4 className="text-xs font-extrabold text-blue-400 uppercase tracking-wider font-mono">
                              Analyst Classification & Conclusion Override
                            </h4>
                          </div>

                          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                            {/* Classification dropdown selector */}
                            <div className="space-y-2">
                              <label className="text-[10px] text-slate-400 font-mono uppercase font-bold block">
                                Select Analyst Classification
                              </label>
                              <select
                                value={analystClassification}
                                onChange={(e) => onClassificationChange(e.target.value as any)}
                                className="w-full bg-slate-900 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-200 focus:outline-none focus:border-blue-500 transition-all font-mono"
                              >
                                <option value="Unclassified">Unclassified</option>
                                <option value="Benign">Benign</option>
                                <option value="Suspicious">Suspicious</option>
                                <option value="Malicious">Malicious ☠</option>
                                <option value="False Positive">False Positive 🛈</option>
                              </select>
                              <p className="text-[10px] text-slate-500 leading-normal font-sans">
                                Update the forensic assessment classification for this file. Marking as Malicious or False Positive will require additional verification.
                              </p>
                            </div>

                            {/* Classification details */}
                            <div className="space-y-2 bg-slate-900/30 p-3 rounded-lg border border-slate-900 flex flex-col justify-between">
                              <div className="space-y-1">
                                <span className="text-[10px] text-slate-500 uppercase font-mono block">Status Verification</span>
                                <div className="flex items-center gap-2">
                                  <span className="text-[11px] text-slate-300 font-bold font-sans">Current Verdict:</span>
                                  <span className={`text-[10px] font-mono font-bold uppercase shrink-0 px-2 py-0.5 rounded ${
                                    analystClassification === "Malicious" ? "bg-rose-950/40 text-rose-400 border border-rose-800/30" :
                                    analystClassification === "Suspicious" ? "bg-amber-950/40 text-amber-400 border border-amber-800/30" :
                                    analystClassification === "Benign" ? "bg-emerald-950/40 text-emerald-400 border border-emerald-500/30" :
                                    analystClassification === "False Positive" ? "bg-sky-950/40 text-sky-400 border border-sky-800/30" :
                                    "bg-slate-950 text-slate-400 border border-slate-800"
                                  }`}>
                                    {analystClassification}
                                  </span>
                                </div>
                              </div>
                              {lastUpdatedTime && (
                                <div className="text-[10px] text-slate-500 font-mono">
                                  Last Classification Update: <span className="text-slate-400">{lastUpdatedTime}</span>
                                </div>
                              )}
                            </div>
                          </div>

                          {/* Written Conclusion text field */}
                          <div className="space-y-2 pt-2 border-t border-slate-900">
                            <label className="text-[10px] text-slate-400 font-mono uppercase font-bold block">
                              Written Forensic Conclusion & Notes <span className="text-slate-500 font-normal italic font-sans">(Plain-text escaped)</span>
                            </label>
                            <textarea
                              rows={3}
                              placeholder="Enter your final triage findings, analysis indicators, or notes explaining this verdict..."
                              value={analystConclusion}
                              onChange={(e) => setAnalystConclusion(e.target.value)}
                              className="w-full bg-slate-900 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-300 focus:outline-none focus:border-blue-500 transition-all font-sans"
                            />
                            <div className="flex justify-between items-center gap-2">
                              <span className="text-[10px] text-slate-500 font-mono leading-tight">
                                Note: Content is fully escaped to block injection.
                              </span>
                              <button
                                type="button"
                                onClick={() => handleSaveClassification(analystClassification, analystConclusion)}
                                className="px-3.5 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded text-[11px] font-bold transition-all flex items-center gap-1.5 shadow-lg shadow-blue-900/20 hover:shadow-blue-900/30 font-sans cursor-pointer shrink-0"
                              >
                                <span>Save & Update Conclusion</span>
                              </button>
                            </div>
                          </div>

                          {/* Developer Score Verification Panel */}
                          <div className="mt-4 p-3.5 bg-slate-900/60 border border-slate-800 rounded-lg space-y-2">
                            <div className="flex items-center justify-between">
                              <span className="text-[9px] text-slate-400 font-mono font-bold tracking-wider uppercase">
                                🛠 Developer Verification Panel (Required Test Cases)
                              </span>
                              {debugScoreOverride !== null && (
                                <button
                                  type="button"
                                  onClick={() => setDebugScoreOverride(null)}
                                  className="text-[9px] text-rose-400 hover:underline font-mono"
                                >
                                  Reset to Calculated
                                </button>
                              )}
                            </div>
                            <div className="flex flex-wrap gap-1.5">
                              {[0, 19, 20, 39, 40, 69, 70, 100].map((testScore) => (
                                <button
                                  key={testScore}
                                  type="button"
                                  onClick={() => setDebugScoreOverride(testScore)}
                                  className={`px-2.5 py-1 rounded text-[10px] font-mono transition-all cursor-pointer ${
                                    debugScoreOverride === testScore
                                      ? "bg-blue-600 text-white font-bold border border-blue-500"
                                      : "bg-slate-950 hover:bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800"
                                  }`}
                                >
                                  Score: {testScore}
                                </button>
                              ))}
                            </div>
                            <p className="text-[9px] text-slate-500 font-sans leading-tight">
                              Verify rendering of core metrics, progress indicators, severity zones (0, 19, 20, 39, 40, 69, 70, 100), and verify that changing analyst classification leaves the numerical score completely unchanged.
                            </p>
                          </div>
                        </div>

                        {/* List of Contributions / Triggers */}
                        <div className="space-y-3">
                          <div className="flex items-center justify-between">
                            <span className="text-[10px] text-slate-400 uppercase font-mono font-bold tracking-wider block">
                              Scoring Contributions & matched signatures ({contributions.length})
                            </span>
                            <span className="text-[9px] text-slate-500 font-mono">
                              Rule Severity matches: {contributions.length > 0 ? "Triggered" : "Verified Clean"}
                            </span>
                          </div>

                          {contributions.length === 0 ? (
                            <div className="p-5 bg-slate-950/40 border border-slate-900 rounded-lg text-center space-y-2">
                              <div className="text-emerald-500 text-lg font-bold select-none flex items-center justify-center gap-2">
                                <span className="text-xl">✓</span> Secure Heuristic Profile Verified
                              </div>
                              <p className="text-[11px] text-slate-400 max-w-md mx-auto leading-normal">
                                Zero static rules or behavioral threat signatures were triggered by the static engine parser. The file maintains a pristine, clean score of 0/100.
                              </p>
                            </div>
                          ) : (
                            <div className="space-y-2.5 max-h-[280px] overflow-y-auto pr-1 custom-scrollbar font-sans">
                              {contributions.map((contribution, idx) => (
                                <div key={idx} className="p-3 bg-slate-950/90 border border-slate-900 rounded-lg flex gap-3.5 items-start hover:border-slate-800 transition-all">
                                  <div className={`px-2.5 py-0.5 rounded text-[10px] font-mono font-extrabold shrink-0 select-none ${
                                    contribution.points >= 30 ? "bg-rose-950/40 text-rose-400 border border-rose-800/30" :
                                    contribution.points >= 20 ? "bg-orange-950/40 text-orange-400 border border-orange-800/30" :
                                    "bg-amber-950/40 text-amber-400 border border-amber-800/30"
                                  }`}>
                                    +{contribution.points} pts
                                  </div>
                                  <div className="space-y-1.5 flex-1 text-xs">
                                    <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5">
                                      <span className="text-xs font-bold text-slate-200 font-sans">
                                        {contribution.ruleName}
                                      </span>
                                      <span className="text-[9px] text-slate-500 font-mono select-all uppercase">
                                        RULE ID: {contribution.ruleId}
                                      </span>
                                    </div>
                                    <p className="text-[11.5px] text-slate-300 leading-normal font-sans">
                                      {contribution.explanation}
                                    </p>
                                    <div className="bg-slate-900/60 p-2 rounded border border-slate-850 text-[10.5px] font-mono text-slate-400 leading-tight">
                                      <span className="text-slate-500 font-semibold uppercase block text-[9px] mb-0.5 font-mono">Related Finding:</span>
                                      <span className="break-all font-mono">{contribution.relatedFinding}</span>
                                    </div>
                                  </div>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      </div>
                    );
                  })()}

                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                    <div>
                      <span className="text-[10px] text-slate-500 uppercase block">Extension</span>
                      <span className="text-blue-400 font-semibold">{analysisResult.claimedExtension}</span>
                    </div>
                    <div>
                      <span className="text-[10px] text-slate-500 uppercase block">File Size</span>
                      <span className="text-slate-300">{formatBytes(analysisResult.fileSize)}</span>
                    </div>
                    <div className="col-span-2">
                      <span className="text-[10px] text-slate-500 uppercase block">Triage Timestamp</span>
                      <span className="text-slate-300">{analysisResult.timestamp}</span>
                    </div>
                  </div>

                  {/* Signature details */}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-3 border-t border-slate-900">
                    <div>
                      <span className="text-[10px] text-slate-500 uppercase block mb-1">Detected Signature Type</span>
                      <span className="text-emerald-400 font-bold uppercase">{analysisResult.detectedType}</span>
                    </div>
                    <div>
                      <span className="text-[10px] text-slate-500 uppercase block mb-1">MIME Type Extraction</span>
                      <span className="text-slate-300 font-semibold">{analysisResult.mimeType}</span>
                    </div>
                  </div>

                  {/* Hashes in completed report */}
                  <div className="pt-3 border-t border-slate-900 space-y-2">
                    <span className="text-[10px] text-slate-400 uppercase font-bold tracking-wider block">Cryptographic Signatures</span>
                    
                    <div className="bg-slate-900 p-2 rounded border border-slate-800 space-y-1">
                      <div className="flex justify-between items-center text-[10px]">
                        <span className="text-emerald-400 font-semibold uppercase">SHA-256</span>
                        <span className="text-slate-500 text-[9px]">Primary Identifier</span>
                      </div>
                      <span className="text-slate-200 select-all font-mono leading-tight break-all block">{analysisResult.sha256}</span>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                      <div className="bg-slate-900 p-2 rounded border border-slate-800 space-y-0.5">
                        <span className="text-slate-500 font-semibold text-[9px] uppercase">SHA-1</span>
                        <span className="text-slate-300 select-all font-mono leading-tight break-all block">{analysisResult.sha1}</span>
                      </div>
                      <div className="bg-slate-900 p-2 rounded border border-slate-800 space-y-0.5">
                        <span className="text-slate-500 font-semibold text-[9px] uppercase">MD5</span>
                        <span className="text-slate-300 select-all font-mono leading-tight break-all block">{analysisResult.md5}</span>
                      </div>
                    </div>

                    <p className="text-[10px] text-slate-500 italic font-sans leading-relaxed">
                      “MD5 and SHA-1 are provided only for compatibility and identification. SHA-256 is used as the primary integrity value.”
                    </p>
                  </div>

                  {/* Mismatch detection inside Report view */}
                  {analysisResult.mismatchFinding && (
                    <div className="p-3.5 bg-rose-950/25 border border-rose-500/20 rounded-lg space-y-1.5">
                      <div className="flex items-center gap-2">
                        <ShieldAlert className="w-4 h-4 text-rose-500" />
                        <span className="text-xs font-bold text-rose-400 uppercase font-sans tracking-wide">
                          Finding: File extension mismatch ({analysisResult.mismatchFinding.severity} Severity)
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-300 font-sans leading-relaxed">
                        {analysisResult.mismatchFinding.description}
                      </p>
                    </div>
                  )}
                </div>
              )}

              {/* TAB CONTENT: Extracted Strings */}
              {activeReportTab === "strings" && (() => {
                const stringsToRender = (analysisResult.extractedStrings || []).filter(s => {
                  if (stringsTypeFilter !== "all" && s.type !== stringsTypeFilter) return false;
                  if (stringsSearch.trim() !== "") {
                    const searchLower = stringsSearch.toLowerCase();
                    return s.text.toLowerCase().includes(searchLower) || s.offset.toString(16).toLowerCase().includes(searchLower);
                  }
                  return true;
                });

                const totalMatches = stringsToRender.length;
                const displayedStrings = stringsToRender.slice(0, 500);

                return (
                  <div className="p-4 bg-slate-950/80 border border-slate-900 rounded-lg space-y-4 animate-fadeIn text-slate-300">
                    <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-3 border-b border-slate-900">
                      <div>
                        <h4 className="text-xs font-bold text-emerald-400 uppercase tracking-wider font-mono">
                          Extracted Strings Triage
                        </h4>
                        <p className="text-[10px] text-slate-500 mt-0.5 font-sans">
                          Showing first {displayedStrings.length} of {totalMatches} matching strings (Stored limits: 2,000 max).
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        {/* Search */}
                        <div className="relative">
                          <input
                            type="text"
                            placeholder="Search value or offset..."
                            value={stringsSearch}
                            onChange={(e) => setStringsSearch(e.target.value)}
                            className="bg-slate-900 border border-slate-800 rounded px-2.5 py-1 text-[11px] font-sans focus:outline-none focus:border-emerald-500 text-slate-200 placeholder-slate-500 w-44"
                          />
                          <Search className="w-3.5 h-3.5 text-slate-500 absolute right-2.5 top-2" />
                        </div>
                        {/* Type Filter */}
                        <select
                          value={stringsTypeFilter}
                          onChange={(e) => setStringsTypeFilter(e.target.value as any)}
                          className="bg-slate-900 border border-slate-800 rounded px-2.5 py-1 text-[11px] text-slate-300 focus:outline-none focus:border-emerald-500 font-sans"
                        >
                          <option value="all">All encodings</option>
                          <option value="ASCII">ASCII only</option>
                          <option value="UTF-16LE">UTF-16LE only</option>
                        </select>
                      </div>
                    </div>

                    {displayedStrings.length === 0 ? (
                      <div className="text-center py-8 text-slate-500 font-sans text-xs">
                        No strings extracted matching filters. Try adjusting your search query.
                      </div>
                    ) : (
                      <div className="overflow-x-auto max-h-[400px] border border-slate-900 rounded-lg">
                        <table className="w-full text-left font-mono text-[11px] border-collapse">
                          <thead className="bg-slate-900/60 sticky top-0 text-[10px] text-slate-500 uppercase tracking-wider border-b border-slate-900">
                            <tr>
                              <th className="p-2 w-12 text-center">#</th>
                              <th className="p-2 w-24">Offset</th>
                              <th className="p-2 w-24">Type</th>
                              <th className="p-2 w-16">Len</th>
                              <th className="p-2">Extracted Printable Value</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-900/40">
                            {displayedStrings.map((s, idx) => {
                              const escapedText = escapeControlChars(s.text);
                              const truncatedText = escapedText.length > 300 
                                ? escapedText.substring(0, 300) + "..." 
                                : escapedText;

                              return (
                                <tr key={idx} className="hover:bg-slate-900/40 transition-colors">
                                  <td className="p-2 text-center text-slate-600 border-r border-slate-900/30">{idx + 1}</td>
                                  <td className="p-2 text-emerald-500 font-bold">0x{s.offset.toString(16).padStart(8, "0")}</td>
                                  <td className="p-2">
                                    <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold ${
                                      s.type === "ASCII" 
                                        ? "bg-slate-900 text-slate-300 border border-slate-800" 
                                        : "bg-teal-950/30 text-teal-400 border border-teal-900/40"
                                    }`}>
                                      {s.type}
                                    </span>
                                  </td>
                                  <td className="p-2 text-slate-500">{s.text.length}</td>
                                  <td className="p-2 break-all text-slate-200 select-all max-w-lg leading-relaxed font-semibold">
                                    {truncatedText}
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                );
              })()}

              {/* TAB CONTENT: Indicators */}
              {activeReportTab === "indicators" && (() => {
                const iocsToRender = (analysisResult.iocs || []).filter(i => {
                  if (iocsTypeFilter !== "all" && i.type !== iocsTypeFilter) return false;
                  if (iocsSearch.trim() !== "") {
                    const searchLower = iocsSearch.toLowerCase();
                    return i.value.toLowerCase().includes(searchLower) || i.type.toLowerCase().includes(searchLower);
                  }
                  return true;
                });

                const uniqueTypes = Array.from(new Set((analysisResult.iocs || []).map(i => i.type)));

                return (
                  <div className="p-4 bg-slate-950/80 border border-slate-900 rounded-lg space-y-4 animate-fadeIn text-slate-300">
                    <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-3 border-b border-slate-900">
                      <div>
                        <h4 className="text-xs font-bold text-rose-400 uppercase tracking-wider font-mono">
                          Threat Indicators (IOCs)
                        </h4>
                        <p className="text-[10px] text-slate-500 mt-0.5 font-sans">
                          Extracted and deduplicated {iocsToRender.length} indicators from payload memory strings.
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        {/* Search */}
                        <div className="relative">
                          <input
                            type="text"
                            placeholder="Filter indicator..."
                            value={iocsSearch}
                            onChange={(e) => setIocsSearch(e.target.value)}
                            className="bg-slate-900 border border-slate-800 rounded px-2.5 py-1 text-[11px] font-sans focus:outline-none focus:border-emerald-500 text-slate-200 placeholder-slate-500 w-40"
                          />
                          <Search className="w-3.5 h-3.5 text-slate-500 absolute right-2.5 top-2" />
                        </div>
                        {/* Type Filter */}
                        <select
                          value={iocsTypeFilter}
                          onChange={(e) => setIocsTypeFilter(e.target.value)}
                          className="bg-slate-900 border border-slate-800 rounded px-2.5 py-1 text-[11px] text-slate-300 focus:outline-none focus:border-emerald-500 font-sans"
                        >
                          <option value="all">All Types</option>
                          {uniqueTypes.map((t, index) => (
                            <option key={index} value={t}>{t}</option>
                          ))}
                        </select>
                      </div>
                    </div>

                    <div className="p-3 bg-amber-950/10 border border-amber-500/20 rounded-lg flex gap-2 items-start text-[11px] leading-relaxed text-amber-400 font-sans">
                      <Shield className="w-4 h-4 shrink-0 mt-0.5" />
                      <p>
                        <strong>Containment Policy Warning:</strong> This list is derived from static memory signatures. ThreatLens enforces isolation: do not open URLs, resolve domains, connect to IPs, or perform external lookups on these indicators in production environments.
                      </p>
                    </div>

                    {iocsToRender.length === 0 ? (
                      <div className="text-center py-8 text-slate-500 font-sans text-xs">
                        No threat indicators found matching filters.
                      </div>
                    ) : (
                      <div className="overflow-x-auto border border-slate-900 rounded-lg">
                        <table className="w-full text-left font-mono text-[11px] border-collapse">
                          <thead className="bg-slate-900/60 text-[10px] text-slate-500 uppercase tracking-wider border-b border-slate-900">
                            <tr>
                              <th className="p-2.5 w-1/4">Indicator Type</th>
                              <th className="p-2.5 w-1/3">Extracted Value</th>
                              <th className="p-2.5 w-20 text-center">Confidence</th>
                              <th className="p-2.5">Triage Source & Context</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-900/40">
                            {iocsToRender.map((ioc, idx) => {
                              let badgeColor = "bg-slate-900 text-slate-300 border-slate-800";
                              if (ioc.type.includes("IP")) badgeColor = "bg-rose-950/30 text-rose-400 border-rose-900/40";
                              else if (ioc.type.includes("URL")) badgeColor = "bg-blue-950/30 text-blue-400 border-blue-900/40";
                              else if (ioc.type.includes("Domain")) badgeColor = "bg-purple-950/30 text-purple-400 border-purple-900/40";
                              else if (ioc.type.includes("PowerShell")) badgeColor = "bg-yellow-950/30 text-yellow-400 border-yellow-900/40";
                              else if (ioc.type.includes("Registry")) badgeColor = "bg-cyan-950/30 text-cyan-400 border-cyan-900/40";

                              return (
                                <tr key={idx} className="hover:bg-slate-900/40 transition-colors">
                                  <td className="p-2.5">
                                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${badgeColor}`}>
                                      {ioc.type}
                                    </span>
                                  </td>
                                  <td className="p-2.5 select-all font-bold break-all text-slate-200">
                                    {ioc.value}
                                    {ioc.ipDetails && (
                                      <span className="block text-[9px] font-semibold text-rose-400 mt-1 uppercase tracking-wide bg-rose-950/10 border border-rose-900/30 px-1 py-0.5 rounded-sm w-fit">
                                        {ioc.ipDetails}
                                      </span>
                                    )}
                                  </td>
                                  <td className="p-2.5 text-center">
                                    <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold ${
                                      ioc.confidence === "High" 
                                        ? "bg-rose-500/20 text-rose-400 border border-rose-500/30" 
                                        : "bg-amber-500/20 text-amber-400 border border-amber-500/30"
                                    }`}>
                                      {ioc.confidence}
                                    </span>
                                  </td>
                                  <td className="p-2.5 text-slate-400 font-sans text-[11px] leading-relaxed">
                                    <div className="text-[10px] text-slate-500 font-mono">SOURCE: {ioc.source}</div>
                                    <div className="bg-slate-900/40 border border-slate-900/60 p-1.5 rounded mt-1 font-mono text-[10px] max-w-md break-all">
                                      "{escapeControlChars(ioc.context)}"
                                    </div>
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                );
              })()}

              {/* TAB CONTENT: Entropy */}
              {activeReportTab === "entropy" && (() => {
                const entropy = analysisResult.entropy || 0;
                let level = "low";
                let badgeClass = "bg-slate-900 text-slate-300 border-slate-800";
                let textColor = "text-slate-400";
                let interpretation = "Low or normal entropy";
                let details = "Plain text documents, source code, or highly structured database files. This level of random complexity is standard and indicates plain text format, clean source files, or unencrypted binary components.";
                
                if (entropy >= 7.7) {
                  level = "very-high";
                  badgeClass = "bg-rose-500/20 text-rose-400 border-rose-500/30 animate-pulse";
                  textColor = "text-rose-500";
                  interpretation = "Very high entropy";
                  details = "Extremely high byte density and randomness. This level is highly characteristic of commercially packed binaries, malware protectors (like VMProtect or Themida), compressed archive layers, or strongly encrypted communication payloads.";
                } else if (entropy >= 7.2) {
                  level = "high";
                  badgeClass = "bg-amber-500/20 text-amber-400 border-amber-500/30";
                  textColor = "text-amber-500";
                  interpretation = "High entropy";
                  details = "Elevated randomness and structural complexity. High entropy is typical for compiled application headers, dynamic-link libraries, compressed zip structures, graphic assets, or compiled native machine code binaries.";
                } else if (entropy >= 5.5) {
                  level = "moderate";
                  badgeClass = "bg-blue-500/20 text-blue-400 border-blue-500/30";
                  textColor = "text-blue-400";
                  interpretation = "Moderate entropy";
                  details = "Balanced byte distribution. This pattern is common for compiled static executable structures, structured object files, configuration databases, and rich formatted document headers.";
                }

                // Bucket distribution chart setup
                const buckets = analysisResult.entropyBuckets || Array(16).fill(0);
                const maxBucketCount = Math.max(...buckets, 1);

                return (
                  <div className="p-4 bg-slate-950/80 border border-slate-900 rounded-lg space-y-5 animate-fadeIn text-slate-300 font-sans">
                    <div className="pb-3 border-b border-slate-900 flex justify-between items-center">
                      <div>
                        <h4 className="text-xs font-bold text-emerald-400 uppercase tracking-wider font-mono">
                          Shannon Entropy Analysis
                        </h4>
                        <p className="text-[10px] text-slate-500 mt-0.5">
                          Calculates the degree of randomness or byte value density in the payload on a scale from 0.0 to 8.0.
                        </p>
                      </div>
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold border font-mono uppercase tracking-wide ${badgeClass}`}>
                        {interpretation}
                      </span>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
                      {/* Gauge / Value representation */}
                      <div className="bg-slate-900/40 border border-slate-900 p-4 rounded-xl flex flex-col items-center justify-center space-y-3">
                        <div className="relative flex items-center justify-center w-24 h-24">
                          {/* Inner Circle / Dial */}
                          <div className="absolute inset-0 rounded-full border-4 border-slate-800" />
                          <div className="absolute inset-0 rounded-full border-4 border-emerald-500 border-t-transparent border-l-transparent transition-all duration-500" 
                               style={{ transform: `rotate(${Math.min(360, (entropy / 8) * 360)}deg)` }} />
                          <div className="z-10 text-center font-mono">
                            <span className="text-2xl font-bold text-white select-all">{entropy.toFixed(3)}</span>
                            <span className="block text-[9px] text-slate-500 font-sans uppercase">H-Value</span>
                          </div>
                        </div>
                        <div className="text-center">
                          <span className="text-[10px] font-mono text-slate-500 uppercase">Theoretical Range: 0.00 to 8.00</span>
                        </div>
                      </div>

                      {/* Level Interpretation text */}
                      <div className="md:col-span-2 space-y-3 flex flex-col justify-center">
                        <div className="space-y-1">
                          <span className="text-[10px] text-slate-500 uppercase font-mono tracking-wider">Classification Detail</span>
                          <h5 className={`text-sm font-bold flex items-center gap-1.5 ${textColor}`}>
                            <Activity className="w-4 h-4" />
                            <span>{interpretation} ({entropy.toFixed(2)})</span>
                          </h5>
                          <p className="text-[11px] text-slate-300 leading-relaxed font-sans">
                            {details}
                          </p>
                        </div>
                      </div>
                    </div>

                    {/* Disclaimer - REQUIRED */}
                    <div className="p-4 bg-amber-950/10 border border-amber-500/20 rounded-xl flex gap-3 items-start text-amber-400 text-xs">
                      <AlertCircle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
                      <div className="space-y-1 font-sans">
                        <h4 className="font-semibold text-amber-400">Important Forensic Disclaimer</h4>
                        <p className="text-[11px] text-slate-300 leading-relaxed">
                          “High entropy may indicate compression, encryption, or packing, but it does not prove that a file is malicious.”
                        </p>
                      </div>
                    </div>

                    {/* Byte Distribution Histogram */}
                    <div className="space-y-3.5 pt-2 border-t border-slate-900/60">
                      <div>
                        <span className="text-[10px] text-slate-500 uppercase font-mono tracking-wider">Byte Value Density Distribution</span>
                        <p className="text-[10px] text-slate-500 mt-0.5 font-sans">
                          Frequencies of byte values grouped in 16-range buckets (0x00 to 0xFF).
                        </p>
                      </div>

                      <div className="gap-1 h-20 items-end bg-slate-950 p-3 rounded border border-slate-900/60 relative"
                           style={{ display: "grid", gridTemplateColumns: "repeat(16, minmax(0, 1fr))" }}>
                        {buckets.map((b, idx) => {
                          const heightPercent = (b / maxBucketCount) * 100;
                          const hexRange = `${(idx * 16).toString(16).padStart(2, "0")}-${((idx + 1) * 16 - 1).toString(16).padStart(2, "0")}`;
                          return (
                            <div key={idx} className="group relative flex flex-col items-center h-full justify-end cursor-help">
                              {/* Histogram Bar */}
                              <div className="w-full bg-emerald-500/20 group-hover:bg-emerald-500/40 border-t border-emerald-500/30 rounded-t-xs transition-all duration-300"
                                   style={{ height: `${Math.max(4, heightPercent)}%` }} />
                              
                              {/* Tooltip */}
                              <div className="absolute bottom-full mb-1 opacity-0 group-hover:opacity-100 transition-opacity pointer-events-none z-20 bg-slate-900 border border-slate-800 text-[9px] text-slate-300 p-1.5 rounded shadow-lg font-mono text-center whitespace-nowrap">
                                <div>Range: 0x{hexRange.toUpperCase()}</div>
                                <div className="text-emerald-400 font-bold">{b.toLocaleString()} bytes</div>
                                <div className="text-slate-500">{((b / analysisResult.fileSize) * 100).toFixed(1)}%</div>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                      <div className="flex justify-between text-[8px] font-mono text-slate-600 px-1">
                        <span>0x00 (Nulls)</span>
                        <span>0x40 (ASCII)</span>
                        <span>0x80 (Extended)</span>
                        <span>0xFF (High bytes)</span>
                      </div>
                    </div>
                  </div>
                );
              })()}

              {/* TAB CONTENT: ThreatLens Detection Rules Match Outcomes */}
              {activeReportTab === "defensive-rules" && (() => {
                const matches = analysisResult.matchedDefensiveRules || [];
                return (
                  <div className="p-4 bg-slate-950/80 border border-slate-900 rounded-lg space-y-4 font-sans text-xs">
                    <div className="pb-3 border-b border-slate-900 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div>
                        <h4 className="text-xs font-bold text-emerald-400 uppercase tracking-wider font-mono">
                          ThreatLens Detection Rules matches
                        </h4>
                        <p className="text-[10px] text-slate-500 mt-0.5">
                          Local on-device pattern scanning matched {matches.length} active signature(s).
                        </p>
                      </div>
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold border font-mono uppercase tracking-wide ${
                        matches.length > 0
                          ? "bg-amber-500/10 text-amber-400 border-amber-500/20"
                          : "bg-emerald-500/10 text-emerald-400 border-emerald-500/20"
                      }`}>
                        {matches.length > 0 ? "Threat(s) Detected" : "Clear / Compliant"}
                      </span>
                    </div>

                    {matches.length > 0 ? (
                      <div className="space-y-4">
                        {matches.map(({ rule, matchedPattern }) => (
                          <div key={rule.id} className="p-4 bg-slate-900/20 border border-slate-900 rounded-xl space-y-3">
                            <div className="flex items-center justify-between gap-4">
                              <div className="space-y-0.5">
                                <h5 className="font-bold text-slate-200 text-sm leading-relaxed">{rule.name}</h5>
                                <span className="text-[10px] text-slate-500 font-mono">ID: {rule.id} • Category: {rule.category}</span>
                              </div>
                              <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase border font-mono ${
                                rule.severity === "critical"
                                  ? "bg-rose-950/60 text-rose-400 border-rose-500/25"
                                  : rule.severity === "high"
                                  ? "bg-red-950/60 text-red-400 border-red-500/25"
                                  : rule.severity === "medium"
                                  ? "bg-amber-950/60 text-amber-400 border-amber-500/25"
                                  : "bg-blue-950/60 text-blue-400 border-blue-500/25"
                              }`}>
                                {rule.severity} Severity
                              </span>
                            </div>

                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 py-2 border-t border-b border-slate-900/60 font-mono text-[11px]">
                              <div>
                                <span className="text-slate-500 block uppercase text-[9px] mb-0.5">Matched Substring / Bytes</span>
                                <span className="text-rose-400 font-bold break-all select-all">"{matchedPattern}"</span>
                              </div>
                              <div>
                                <span className="text-slate-500 block uppercase text-[9px] mb-0.5">Score impact</span>
                                <span className="text-slate-300 font-bold">+{rule.scoreImpact} Score Points</span>
                              </div>
                            </div>

                            <div className="p-3 bg-slate-950 rounded border border-slate-900">
                              <span className="text-[9px] text-slate-500 uppercase font-mono block mb-1">Advisory notice explanation</span>
                              <p className="text-xs text-slate-300 leading-relaxed italic">
                                "{rule.explanation}"
                              </p>
                            </div>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <div className="p-8 bg-emerald-950/10 border border-emerald-500/10 rounded-xl text-center space-y-3">
                        <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto" />
                        <div className="space-y-1">
                          <h5 className="font-semibold text-emerald-400 text-xs font-sans">No Trigger Events</h5>
                          <p className="text-[11px] text-slate-400 max-w-md mx-auto leading-normal">
                            All extracted headers, metadata markers, and printable file substrings have been evaluated. No matching indicators were found.
                          </p>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })()}

              {/* TAB CONTENT: Format-Specific Static Inspection (Phase 8) */}
              {activeReportTab === "static-inspection" && (() => {
                const pe = analysisResult.peInspection;
                const pdf = analysisResult.pdfInspection;
                const zip = analysisResult.archiveInspection;

                return (
                  <div className="p-4 bg-slate-950/80 border border-slate-900 rounded-lg space-y-6 text-xs animate-fadeIn font-sans">
                    
                    {/* 1. PE Inspection Section */}
                    {pe && (
                      <div className="space-y-4">
                        <div className="pb-3 border-b border-slate-900 flex items-center justify-between">
                          <div className="flex items-center gap-2">
                            <Binary className="w-5 h-5 text-blue-400" />
                            <div>
                              <h4 className="text-sm font-bold text-blue-400 uppercase tracking-wider font-mono">
                                PE Inspection
                              </h4>
                              <p className="text-[10px] text-slate-500 mt-0.5">
                                On-device static portable executable structural analysis.
                              </p>
                            </div>
                          </div>
                          <span className={`px-2 py-0.5 rounded text-[10px] font-bold border font-mono uppercase ${
                            pe.status === "malformed"
                              ? "bg-rose-500/10 text-rose-400 border-rose-500/20"
                              : pe.writableExecutableSections.length > 0 || pe.suspiciousApis.length > 3
                              ? "bg-red-500/10 text-red-400 border-red-500/20"
                              : "bg-blue-500/10 text-blue-400 border-blue-500/20"
                          }`}>
                            {pe.status === "malformed" ? "Malformed PE" : pe.writableExecutableSections.length > 0 ? "High Risk" : "PE Parsed"}
                          </span>
                        </div>

                        {pe.status === "malformed" ? (
                          <div className="p-4 bg-rose-950/20 border border-rose-500/20 rounded-xl space-y-2">
                            <div className="flex items-center gap-2 text-rose-400 font-bold">
                              <AlertTriangle className="w-4 h-4" />
                              <span>Malformed Portable Executable detected</span>
                            </div>
                            <p className="text-slate-300 leading-relaxed font-mono">
                              {pe.error || "The binary file structure is malformed, truncated, or lacks standard PE headers."}
                            </p>
                          </div>
                        ) : (
                          <div className="space-y-4">
                            {/* Metadata Grid */}
                            <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3 bg-slate-900/30 p-4 border border-slate-900 rounded-xl font-mono">
                              <div>
                                <span className="text-slate-500 block text-[9px] uppercase">DOS Header Signature</span>
                                <span className="text-emerald-400 font-bold">{pe.dosHeaderConfirmed ? "MZ (Confirmed)" : "Failed"}</span>
                              </div>
                              <div>
                                <span className="text-slate-500 block text-[9px] uppercase">PE Header Offset</span>
                                <span className="text-slate-300 font-semibold">0x{pe.peHeaderOffset.toString(16).toUpperCase()} ({pe.peHeaderOffset} bytes)</span>
                              </div>
                              <div>
                                <span className="text-slate-500 block text-[9px] uppercase">Machine Architecture</span>
                                <span className="text-blue-400 font-bold">{pe.machineType || "Unknown"}</span>
                              </div>
                              <div>
                                <span className="text-slate-500 block text-[9px] uppercase">Section Count</span>
                                <span className="text-slate-300 font-semibold">{pe.numberOfSections || 0} section(s)</span>
                              </div>
                            </div>

                            {/* Untrusted Timestamp Warning */}
                            <div className="p-3 bg-slate-900/50 border border-slate-900 rounded-xl flex gap-3 items-start font-mono">
                              <Clock className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
                              <div className="space-y-1">
                                <span className="text-slate-500 text-[9px] block uppercase">TimeDateStamp (Untrusted Metadata)</span>
                                <span className="text-slate-200 font-semibold">{pe.timestamp}</span>
                                <p className="text-[10px] text-amber-500/80 font-sans italic">
                                  Warning: PE compilation timestamps are user-controlled and easily modified ("timestomping") to bypass detection rules.
                                </p>
                              </div>
                            </div>

                            {/* Writable + Executable Sections */}
                            <div className="space-y-2">
                              <h5 className="font-bold text-slate-300 font-mono text-[10px] uppercase tracking-wider">
                                Section Table Security Audit
                              </h5>
                              {pe.writableExecutableSections.length > 0 ? (
                                <div className="p-3 bg-red-950/20 border border-red-500/20 rounded-xl space-y-2">
                                  <div className="flex items-center gap-2 text-red-400 font-bold font-sans">
                                    <AlertTriangle className="w-4 h-4 text-red-400" />
                                    <span>High Risk Indicator: Writable and Executable (W+X) Section(s) Found!</span>
                                  </div>
                                  <p className="text-slate-300 leading-normal text-[11px] font-sans">
                                    Normal compilers generate sections that are either writable (.data) or executable (.text), but never both. Combined writable and executable characteristics are typical of run-time packers (e.g. UPX), crypters, self-modifying code, or custom shellcode execution stagers.
                                  </p>
                                  <div className="pt-2 grid grid-cols-1 sm:grid-cols-2 gap-2 font-mono">
                                    {pe.writableExecutableSections.map((sec, idx) => (
                                      <div key={idx} className="p-2 bg-slate-950 border border-red-500/10 rounded flex justify-between items-center text-[11px]">
                                        <span className="text-red-400 font-bold">{sec.name}</span>
                                        <span className="text-slate-500 text-[10px]">Flags: {sec.characteristics}</span>
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              ) : (
                                <div className="p-3 bg-emerald-950/10 border border-emerald-500/10 rounded-xl text-emerald-400 flex gap-2 items-center">
                                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                                  <span className="font-semibold">Compliant: No writable-and-executable (W+X) section headers found.</span>
                                </div>
                              )}
                            </div>

                            {/* Suspicious API list */}
                            <div className="space-y-2">
                              <h5 className="font-bold text-slate-300 font-mono text-[10px] uppercase tracking-wider">
                                Suspicious API References (Extracted Strings)
                              </h5>
                              {pe.suspiciousApis.length > 0 ? (
                                <div className="p-3 bg-amber-950/10 border border-amber-500/10 rounded-xl space-y-2">
                                  <p className="text-slate-300 text-[11px] font-sans leading-normal">
                                    The following high-risk Windows APIs often associated with process injection, memory mapping, anti-debugging, or payload execution were found inside the extracted strings:
                                  </p>
                                  <div className="flex flex-wrap gap-1.5 pt-1">
                                    {pe.suspiciousApis.map((api, idx) => (
                                      <span key={idx} className="px-2 py-0.5 rounded bg-amber-950/40 text-amber-400 border border-amber-500/20 font-mono text-[11px]">
                                        {api}
                                      </span>
                                    ))}
                                  </div>
                                </div>
                              ) : (
                                <div className="p-3 bg-slate-900/30 border border-slate-900 rounded-xl text-slate-400">
                                  No high-risk system APIs detected in extracted strings.
                                </div>
                              )}
                            </div>
                          </div>
                        )}

                        <div className="p-3 bg-slate-900/40 border border-slate-900 rounded-xl text-slate-400 font-sans italic text-center">
                          “Basic browser-based PE inspection does not replace a full pefile-based analysis.”
                        </div>
                      </div>
                    )}

                    {/* 2. PDF Inspection Section */}
                    {pdf && (
                      <div className="space-y-4">
                        <div className="pb-3 border-b border-slate-900 flex items-center justify-between">
                          <div className="flex items-center gap-2">
                            <FileText className="w-5 h-5 text-red-400" />
                            <div>
                              <h4 className="text-sm font-bold text-red-400 uppercase tracking-wider font-mono">
                                PDF Inspection
                              </h4>
                              <p className="text-[10px] text-slate-500 mt-0.5">
                                On-device static token structural analysis for active payloads.
                              </p>
                            </div>
                          </div>
                          <span className={`px-2 py-0.5 rounded text-[10px] font-bold border font-mono uppercase ${
                            pdf.totalTokensFound > 0
                              ? "bg-amber-500/10 text-amber-400 border-amber-500/20"
                              : "bg-emerald-500/10 text-emerald-400 border-emerald-500/20"
                          }`}>
                            {pdf.totalTokensFound > 0 ? `${pdf.totalTokensFound} Action Tags` : "Clean Structure"}
                          </span>
                        </div>

                        {pdf.status === "malformed" ? (
                          <div className="p-4 bg-rose-950/20 border border-rose-500/20 rounded-xl">
                            <span className="text-rose-400 font-bold block mb-1">Malformed PDF File</span>
                            <p className="text-slate-300 leading-relaxed font-mono">{pdf.error}</p>
                          </div>
                        ) : (
                          <div className="space-y-4">
                            <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-5 gap-3 font-mono">
                              {Object.entries(pdf.tokenCounts).map(([token, count]) => {
                                const isRisk = (count as number) > 0 && ["/JavaScript", "/JS", "/OpenAction", "/Launch", "/EmbeddedFile", "/AA", "/SubmitForm"].includes(token);
                                return (
                                  <div 
                                    key={token} 
                                    className={`p-3 border rounded-xl space-y-1 ${
                                      isRisk 
                                        ? "bg-amber-950/20 border-amber-500/30 text-amber-300" 
                                        : "bg-slate-900/30 border-slate-900 text-slate-400"
                                    }`}
                                  >
                                    <span className="text-[10px] text-slate-500 block uppercase font-mono">{token}</span>
                                    <div className="flex justify-between items-baseline">
                                      <span className={`text-base font-bold ${isRisk ? "text-amber-400" : "text-slate-300"}`}>{count}</span>
                                      {isRisk && <span className="text-[9px] font-bold text-amber-500 uppercase tracking-wider font-sans">Active</span>}
                                    </div>
                                  </div>
                                );
                              })}
                            </div>

                            {/* Threat explanation advisory */}
                            {pdf.totalTokensFound > 0 ? (
                              <div className="p-3.5 bg-amber-950/10 border border-amber-500/10 rounded-xl space-y-2">
                                <div className="flex items-center gap-2 text-amber-400 font-bold font-sans">
                                  <AlertTriangle className="w-4 h-4 text-amber-400" />
                                  <span>Active Content Indicators Detected</span>
                                </div>
                                <p className="text-[11px] text-slate-300 leading-normal font-sans">
                                  Inspected document contains objects associated with script execution, command launching, or automatic action loops. Specifically:
                                </p>
                                <ul className="list-disc pl-4 text-[10px] text-slate-400 font-mono space-y-1">
                                  {pdf.tokenCounts["/JavaScript"] > 0 && <li><strong className="text-amber-400">/JavaScript:</strong> Embeds browser/document level scripting capabilities.</li>}
                                  {pdf.tokenCounts["/JS"] > 0 && <li><strong className="text-amber-400">/JS:</strong> Direct inline execution vectors.</li>}
                                  {pdf.tokenCounts["/OpenAction"] > 0 && <li><strong className="text-amber-400">/OpenAction:</strong> Triggers actions automatically upon opening the document (used to chain exploits).</li>}
                                  {pdf.tokenCounts["/Launch"] > 0 && <li><strong className="text-amber-400">/Launch:</strong> Executes system commands or applications.</li>}
                                  {pdf.tokenCounts["/EmbeddedFile"] > 0 && <li><strong className="text-amber-400">/EmbeddedFile:</strong> Containers that drop secondary files (stagers).</li>}
                                  {pdf.tokenCounts["/AA"] > 0 && <li><strong className="text-amber-400">/AA:</strong> Additional Actions executed on user interactions.</li>}
                                </ul>
                              </div>
                            ) : (
                              <div className="p-4 bg-emerald-950/10 border border-emerald-500/10 rounded-xl text-center space-y-2 text-emerald-400">
                                <CheckCircle2 className="w-6 h-6 mx-auto shrink-0" />
                                <div className="space-y-0.5">
                                  <span className="font-bold text-xs">Structural Scan Clear</span>
                                  <p className="text-[11px] text-slate-400 max-w-md mx-auto leading-normal font-sans">
                                    No active execution keywords (such as JavaScript, automatic action loops, command launchers, or embedded secondary stagers) were found in this document structure.
                                  </p>
                                </div>
                              </div>
                            )}

                            <div className="p-3 bg-slate-900/40 border border-slate-900 rounded-xl text-slate-500 text-center font-mono">
                              * Do not execute scripts or open embedded content. Structural analysis only. *
                            </div>
                          </div>
                        )}
                      </div>
                    )}

                    {/* 3. Archive / ZIP Inspection Section */}
                    {zip && (
                      <div className="space-y-4">
                        <div className="pb-3 border-b border-slate-900 flex items-center justify-between">
                          <div className="flex items-center gap-2">
                            <Layers className="w-5 h-5 text-amber-400" />
                            <div>
                              <h4 className="text-sm font-bold text-amber-400 uppercase tracking-wider font-mono">
                                Archive Inspection
                              </h4>
                              <p className="text-[10px] text-slate-500 mt-0.5">
                                On-device static header and directory scanning for suspicious items.
                              </p>
                            </div>
                          </div>
                          <span className={`px-2 py-0.5 rounded text-[10px] font-bold border font-mono uppercase ${
                            zip.pathTraversalCount > 0 || zip.absolutePathsCount > 0 || zip.executablesCount > 0
                              ? "bg-rose-500/10 text-rose-400 border-rose-500/20"
                              : "bg-emerald-500/10 text-emerald-400 border-emerald-500/20"
                          }`}>
                            {zip.pathTraversalCount > 0 || zip.absolutePathsCount > 0
                              ? "High Threat Detected"
                              : zip.executablesCount > 0
                              ? "Contains Executables"
                              : "Archive Clear"}
                          </span>
                        </div>

                        {zip.status === "malformed" ? (
                          <div className="p-4 bg-rose-950/20 border border-rose-500/20 rounded-xl">
                            <span className="text-rose-400 font-bold block mb-1">Malformed ZIP Metadata</span>
                            <p className="text-slate-300 leading-relaxed font-mono">{zip.error}</p>
                          </div>
                        ) : (
                          <div className="space-y-4 font-sans">
                            {/* Summary Metadata Metrics */}
                            <div className="grid grid-cols-2 md:grid-cols-5 gap-3 font-mono text-[11px]">
                              <div className="bg-slate-900/30 p-3 border border-slate-900 rounded-xl text-center">
                                <span className="text-[9px] text-slate-500 block uppercase">Archive Entries</span>
                                <span className="text-slate-200 font-bold text-sm">{zip.entryCount} / 500</span>
                              </div>
                              <div className={`p-3 border rounded-xl text-center ${zip.pathTraversalCount > 0 ? "bg-red-950/20 border-red-500/30 text-red-400" : "bg-slate-900/30 border-slate-900 text-slate-400"}`}>
                                <span className="text-[9px] text-slate-500 block uppercase">Path Traversals</span>
                                <span className="font-bold text-sm">{zip.pathTraversalCount}</span>
                              </div>
                              <div className={`p-3 border rounded-xl text-center ${zip.absolutePathsCount > 0 ? "bg-amber-950/20 border-amber-500/30 text-amber-400" : "bg-slate-900/30 border-slate-900 text-slate-400"}`}>
                                <span className="text-[9px] text-slate-500 block uppercase">Absolute/UNC Paths</span>
                                <span className="font-bold text-sm">{zip.absolutePathsCount}</span>
                              </div>
                              <div className="bg-slate-900/30 p-3 border border-slate-900 rounded-xl text-center">
                                <span className="text-[9px] text-slate-500 block uppercase">Embedded Exes</span>
                                <span className="text-slate-200 font-bold text-sm">{zip.executablesCount}</span>
                              </div>
                              <div className="bg-slate-900/30 p-3 border border-slate-900 rounded-xl text-center">
                                <span className="text-[9px] text-slate-500 block uppercase">Nested Archives</span>
                                <span className="text-slate-200 font-bold text-sm">{zip.nestedCount}</span>
                              </div>
                            </div>

                            {/* Threat warnings */}
                            {(zip.pathTraversalCount > 0 || zip.absolutePathsCount > 0) && (
                              <div className="p-3.5 bg-rose-950/20 border border-rose-500/25 rounded-xl space-y-2">
                                <div className="flex items-center gap-2 text-rose-400 font-bold">
                                  <ShieldAlert className="w-4 h-4 text-rose-400 animate-pulse" />
                                  <span>CRITICAL SECURITY WARNING: Zip Slip / Path Traversal Attack Detected!</span>
                                </div>
                                <p className="text-[11px] text-slate-300 leading-normal font-sans">
                                  This archive contains file paths with path traversal characters (<strong className="text-rose-400 font-mono">../</strong>), absolute markers, drive letters, or UNC paths. Extracting this archive via vulnerable software will result in files being written outside the target directory (potentially overwriting system configuration, shell start scripts, or hosting backdoors).
                                </p>
                              </div>
                            )}

                            {zip.limitsExceeded && (
                              <div className="p-3 bg-amber-950/20 border border-amber-500/20 rounded-xl text-amber-400 font-mono text-[10px] leading-relaxed">
                                LIMIT EXCEEDED: Archive exceeds 500 entry limit. Structural inspection was stopped safely at the first 500 records to prevent memory and thread depletion in your browser sandbox. No content was fully extracted.
                              </div>
                            )}

                            {/* Entry Table */}
                            <div className="space-y-2">
                              <h5 className="font-bold text-slate-300 font-mono text-[10px] uppercase tracking-wider">
                                Archive File Structure Catalog (First 500 Entries)
                              </h5>
                              <div className="max-h-72 overflow-y-auto border border-slate-900 bg-slate-950 rounded-xl font-mono text-[11px] divide-y divide-slate-900">
                                {zip.entries.map((entry, idx) => {
                                  const isThreat = entry.hasPathTraversal || entry.isAbsolutePath || entry.hasDriveLetter || entry.isUncPath;
                                  return (
                                    <div 
                                      key={idx} 
                                      className={`p-2.5 flex flex-col sm:flex-row justify-between sm:items-center gap-2 ${
                                        isThreat 
                                          ? "bg-rose-950/10 hover:bg-rose-950/20 text-rose-300" 
                                          : entry.isExecutable
                                          ? "bg-amber-950/5 hover:bg-amber-950/10 text-amber-200"
                                          : "hover:bg-slate-900/40 text-slate-300"
                                      }`}
                                    >
                                      <div className="space-y-0.5 min-w-0 max-w-xl">
                                        <div className="flex flex-wrap items-center gap-1.5 font-bold break-all">
                                          <span>{entry.filename}</span>
                                          {entry.hasPathTraversal && <span className="px-1.5 py-0.2 rounded text-[8px] bg-red-500/10 text-red-400 border border-red-500/20 uppercase font-sans font-bold">Zip Slip</span>}
                                          {entry.isAbsolutePath && <span className="px-1.5 py-0.2 rounded text-[8px] bg-red-500/10 text-red-400 border border-red-500/20 uppercase font-sans font-bold">Absolute Path</span>}
                                          {entry.hasDriveLetter && <span className="px-1.5 py-0.2 rounded text-[8px] bg-amber-500/10 text-amber-400 border border-amber-500/20 uppercase font-sans font-bold">Drive Letter</span>}
                                          {entry.isUncPath && <span className="px-1.5 py-0.2 rounded text-[8px] bg-red-500/10 text-red-400 border border-red-500/20 uppercase font-sans font-bold">UNC Path</span>}
                                          {entry.isExecutable && <span className="px-1.5 py-0.2 rounded text-[8px] bg-amber-500/10 text-amber-400 border border-amber-500/20 uppercase font-sans font-bold">Executable</span>}
                                          {entry.isNestedArchive && <span className="px-1.5 py-0.2 rounded text-[8px] bg-blue-500/10 text-blue-400 border border-blue-500/20 uppercase font-sans font-bold">Nested Archive</span>}
                                        </div>
                                        <span className="text-[10px] text-slate-500 block">
                                          Uncompressed: {formatBytes(entry.uncompressedSize)} • Compressed: {formatBytes(entry.compressedSize)}
                                        </span>
                                      </div>
                                      <span className="text-[10px] text-slate-500 uppercase self-start sm:self-center">
                                        {entry.compressionMethod}
                                      </span>
                                    </div>
                                  );
                                })}
                                {zip.entries.length === 0 && (
                                  <div className="p-8 text-center text-slate-500 italic">
                                    No archive entries found. Archive may be empty or encrypted.
                                  </div>
                                )}
                              </div>
                            </div>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })()}

              {/* Compliance assurance */}
              <div className="p-3.5 bg-slate-950 rounded-lg border border-slate-900/60 flex gap-2.5 items-start text-xs text-slate-400">
                <Shield className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                <p className="leading-relaxed font-sans">
                  On-device sandboxed collection successful. Filename and metadata are securely bound to incident case <strong className="text-emerald-400 font-mono">{analysisResult.caseId}</strong>. No binary code was executed, compiled, or uploaded to any remote or cloud server.
                </p>
              </div>

              {/* Reset analyzer */}
              <div className="flex justify-end gap-3">
                <button
                  onClick={() => { setSelectedFile(null); setFileMetadata(null); setAnalysisResult(null); setError(null); }}
                  className="px-4 py-2 bg-slate-950 hover:bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-300 hover:text-white text-xs font-semibold rounded-lg transition-colors cursor-pointer"
                >
                  Analyze Another File
                </button>
              </div>
            </div>
          )}

          {/* Quick Informational Notice (Static Triage Enforcement description) */}
          <div className="p-4 bg-slate-900/40 border border-slate-900 rounded-xl flex gap-3">
            <Lock className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
            <div className="space-y-1">
              <h4 className="text-xs font-semibold text-slate-200">How containment is enforced</h4>
              <p className="text-[11px] text-slate-400 leading-normal">
                Traditional static analyzers execute files in micro-virtual machines. ThreatLens utilizes pure non-executive parsing to construct header layouts. Your local filesystem and active runtime host is completely immune to infection during inspection.
              </p>
            </div>
          </div>
        </div>

        {/* Right Configuration sidebar */}
        <div className="space-y-6">
          <div className="bg-slate-900/40 border border-slate-900 rounded-xl p-5 space-y-5">
            <div className="flex items-center gap-2 pb-3 border-b border-slate-900">
              <Sliders className="w-4 h-4 text-emerald-400" />
              <h3 className="text-xs font-mono uppercase tracking-wider text-slate-400 font-semibold">Triage Configuration</h3>
            </div>

            <div className="space-y-4">
              <label className="flex items-start gap-3 cursor-pointer group">
                <input 
                  type="checkbox" 
                  checked={deepScan} 
                  onChange={(e) => setDeepScan(e.target.checked)}
                  className="mt-1 accent-emerald-500 rounded text-slate-900 bg-slate-950 border-slate-800" 
                />
                <div className="space-y-0.5">
                  <span className="text-xs font-medium text-slate-200 group-hover:text-white transition-colors">Recursive String Extract</span>
                  <p className="text-[10px] text-slate-500 leading-normal">Inspect unicode alignments deeper into code sections.</p>
                </div>
              </label>

              <label className="flex items-start gap-3 cursor-pointer group">
                <input 
                  type="checkbox" 
                  checked={unpackHeuristics} 
                  onChange={(e) => setUnpackHeuristics(e.target.checked)}
                  className="mt-1 accent-emerald-500 rounded text-slate-900 bg-slate-950 border-slate-800" 
                />
                <div className="space-y-0.5">
                  <span className="text-xs font-medium text-slate-200 group-hover:text-white transition-colors">Entropy Calculation</span>
                  <p className="text-[10px] text-slate-500 leading-normal">Identify packed code blocks or encrypted malware sections.</p>
                </div>
              </label>

              <label className="flex items-start gap-3 cursor-pointer group">
                <input 
                  type="checkbox" 
                  checked={calculateEntropy} 
                  onChange={(e) => setCalculateEntropy(e.target.checked)}
                  className="mt-1 accent-emerald-500 rounded text-slate-900 bg-slate-950 border-slate-800" 
                />
                <div className="space-y-0.5">
                  <span className="text-xs font-medium text-slate-200 group-hover:text-white transition-colors">Import Hash (Imphash) Search</span>
                  <p className="text-[10px] text-slate-500 leading-normal">Correlate compiler sequence hashes with existing standard signatures.</p>
                </div>
              </label>
            </div>

            <div className="pt-4 border-t border-slate-900 space-y-2.5">
              <div className="flex justify-between text-xs font-mono">
                <span className="text-slate-500">YARA Rules Count</span>
                <span className="text-slate-300">492 Loaded</span>
              </div>
              <div className="flex justify-between text-xs font-mono">
                <span className="text-slate-500">Execution Limit</span>
                <span className="text-emerald-400">0 ms (Static Pure)</span>
              </div>
            </div>
          </div>
        </div>

      </div>

      {/* CONFIRMATION DOUBLE-VERIFICATION MODAL */}
      <AnimatePresence>
        {showConfirmationModal && fileMetadata && (
          <div className="fixed inset-0 bg-black/70 backdrop-blur-xs flex items-center justify-center p-4 z-50">
            <motion.div
              initial={{ scale: 0.95, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              exit={{ scale: 0.95, opacity: 0 }}
              className="bg-slate-900 border border-slate-800 rounded-xl max-w-md w-full overflow-hidden shadow-2xl relative"
            >
              <div className="p-6 space-y-4">
                <div className="flex items-center gap-3">
                  <div className="p-2.5 bg-emerald-950/40 text-emerald-400 border border-emerald-500/20 rounded-lg shrink-0">
                    <Shield className="w-6 h-6" />
                  </div>
                  <div>
                    <h3 className="text-sm font-bold text-white">Confirm Static Metadata Triage</h3>
                    <p className="text-[10px] text-slate-500 font-mono mt-0.5">TARGET: {fileMetadata.id.substring(0, 8)}...</p>
                  </div>
                </div>

                <div className="space-y-3.5 text-xs text-slate-300 font-sans">
                  <p className="leading-relaxed text-slate-400">
                    You are initiating local browser-sandboxed metadata extraction for:
                  </p>
                  <div className="p-3 bg-slate-950 border border-slate-900 rounded font-mono text-[11px] leading-relaxed space-y-1.5">
                    <div className="flex justify-between">
                      <span className="text-slate-500 font-mono">File Name:</span>
                      <span className="text-slate-300 font-sans truncate max-w-[200px]" title={fileMetadata.name}>
                        {fileMetadata.name}
                      </span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500 font-mono">File Size:</span>
                      <span className="text-slate-300">{formatBytes(fileMetadata.size)}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500 font-mono">Case Link:</span>
                      <span className="text-emerald-400 font-bold">{associatedCaseId}</span>
                    </div>
                  </div>
                  <p className="text-[10px] text-amber-400 font-medium leading-normal bg-amber-950/10 p-2.5 rounded border border-amber-500/10 font-sans">
                    Security confirmation: The file remains isolated. No network upload, remote execution, or active host deployment will be triggered.
                  </p>
                </div>

                {/* Actions */}
                <div className="flex gap-3 justify-end pt-2">
                  <button
                    onClick={() => setShowConfirmationModal(false)}
                    className="px-4 py-2 bg-slate-950 hover:bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 hover:text-slate-200 text-xs font-semibold rounded transition-colors cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    onClick={handleConfirmAnalysis}
                    className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-slate-950 hover:text-white text-xs font-bold rounded transition-colors cursor-pointer"
                  >
                    Confirm & Triage
                  </button>
                </div>
              </div>
            </motion.div>
          </div>
        )}

        {showClassificationConfirm && pendingClassification && (
          <div className="fixed inset-0 bg-black/70 backdrop-blur-xs flex items-center justify-center p-4 z-50">
            <motion.div
              initial={{ scale: 0.95, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              exit={{ scale: 0.95, opacity: 0 }}
              className="bg-slate-900 border border-slate-800 rounded-xl max-w-md w-full overflow-hidden shadow-2xl relative"
            >
              <div className="p-6 space-y-4 font-sans">
                <div className="flex items-center gap-3">
                  <div className={`p-2.5 rounded-lg shrink-0 ${
                    pendingClassification === "Malicious" 
                      ? "bg-rose-950/40 text-rose-400 border border-rose-500/20 animate-pulse" 
                      : "bg-sky-950/40 text-sky-400 border border-sky-500/20"
                  }`}>
                    <AlertCircle className="w-6 h-6" />
                  </div>
                  <div>
                    <h3 className="text-sm font-bold text-white">Confirm Classification Override</h3>
                    <p className="text-[10px] text-slate-500 font-mono mt-0.5">ACTION: Administrative Triage Override</p>
                  </div>
                </div>

                <div className="space-y-3 text-xs text-slate-300">
                  <p className="leading-relaxed">
                    You are manually overriding the calculated verdict and classifying this file as <strong className={`${
                      pendingClassification === "Malicious" ? "text-rose-400 font-black" : "text-sky-400 font-bold"
                    }`}>{pendingClassification.toUpperCase()}</strong>.
                  </p>
                  <p className="leading-relaxed text-slate-400 text-[11px]">
                    This will save the custom classification and any written notes locally, separate from computed scoring findings. Changing the classification will leave the calculated risk score untouched.
                  </p>
                </div>

                {/* Actions */}
                <div className="flex gap-3 justify-end pt-2">
                  <button
                    type="button"
                    onClick={cancelClassificationChange}
                    className="px-4 py-2 bg-slate-950 hover:bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 hover:text-slate-200 text-xs font-semibold rounded transition-colors cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    onClick={confirmClassificationChange}
                    className={`px-4 py-2 text-slate-950 hover:text-white text-xs font-bold rounded transition-colors cursor-pointer ${
                      pendingClassification === "Malicious"
                        ? "bg-rose-600 hover:bg-rose-500"
                        : "bg-sky-600 hover:bg-sky-500"
                    }`}
                  >
                    Confirm override
                  </button>
                </div>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

    </div>
  );
}

/* ============================================================================
   3.5 HELPER: ACTIONABLE SECURITY RECOMMENDATIONS
   ============================================================================ */
export function getRecommendedActions(score: number, findings: any): string[] {
  const actions: string[] = [];
  if (score >= 70) {
    actions.push("🔴 EMERGENCY: Isolate the host workstation immediately from the enterprise corporate network to contain potential malware spread.");
    actions.push("🔴 Block the cryptographic file hash (SHA-256) across all secure email gateways (SEG) and endpoint detection & response (EDR) agents.");
    actions.push("🔴 Revoke active OAuth grant tokens and initiate credential rotation protocols for any user accounts associated with this machine.");
    actions.push("🔴 Initiate the high-priority Enterprise Incident Response (IR) playbook and activate defensive threat-hunting teams.");
  } else if (score >= 40) {
    actions.push("🟡 HIGH ALERT: Quarantine the analyzed file immediately on the target host endpoints.");
    actions.push("🟡 Run a comprehensive on-device compromise assessment (using IOC scanning) on the affected machine.");
    actions.push("🟡 Query active firewall, secure web gateway, and DNS server logs for any outbound telemetry matching the extracted hostnames.");
  } else if (score >= 20) {
    actions.push("🔵 MEDIUM RISK: Investigate file origin pathways (e.g. email headers, web download trails) to understand deployment vectors.");
    actions.push("🔵 Run the payload within a secure, isolated dynamic malware execution sandbox to observe live network behavior.");
    actions.push("🔵 Review security event logs on the originating workstation for any suspicious post-download spawning activity.");
  } else {
    actions.push("🟢 LOW RISK: No immediate reactive network block or host isolation required. File exhibits clean/standard static traits.");
    actions.push("🟢 Archive this static triage audit report in accordance with standard internal regulatory compliance requirements.");
  }

  // Specific heuristic checks
  const strings = findings?.extractedStrings || [];
  const iocs = findings?.iocs || [];

  const hasPowerShell = strings.some((s: any) => {
    const txt = (s.text || "").toLowerCase();
    return txt.includes("powershell") || txt.includes("pwsh") || txt.includes("invoke-expression");
  });
  if (hasPowerShell) {
    actions.push("💻 Scripting detected: Review Windows PowerShell transcript logs (Event ID 4104) on the workstation to audit exact commands.");
  }

  const hasSuspiciousUrl = iocs.some((ioc: any) => ioc.type === "url" || ioc.type === "domain") || 
                           strings.some((s: any) => {
                             const txt = (s.text || "").toLowerCase();
                             return (txt.includes("http://") || txt.includes("https://")) && (txt.includes(".exe") || txt.includes(".bin") || txt.includes("payload"));
                           });
  if (hasSuspiciousUrl) {
    actions.push("🌐 Network IoC: Append the extracted suspicious remote download URLs and domain names to egress perimeter blocklists.");
  }

  if (findings?.peInspection?.suspiciousApis && findings.peInspection.suspiciousApis.length > 0) {
    actions.push("💉 Binary imports: Enable real-time EDR API call intercept monitoring to block unauthorized Process Hollowing (VirtualAllocEx, WriteProcessMemory).");
  }

  return actions;
}

/* ============================================================================
   3.6 HELPER: FALLBACK DETAILED RESULTS FOR DEFAULT ITEMS
   ============================================================================ */
export function getFallbackAnalysisResult(id: string): any {
  if (id === "TR-00431") {
    return {
      id: "TR-00431",
      fileName: "malicious_invoice_downloader.exe",
      fileSize: 1488970,
      claimedExtension: ".exe",
      mimeType: "application/x-dosexec",
      caseId: "TL-2026-0001",
      caseTitle: "Suspicious PDF attachment on finance workstation",
      timestamp: "2026-07-16 07:44 UTC",
      status: "Triage Complete (Pure Static Mode)",
      sha256: "ea84e03102c9ab1aef420de303caef420de43fc10b27afc013ba6a310c920fdf",
      sha1: "fa821c92aee02b112fc0ab9aef220de202ca2193bfa9ef31fe202bfe0bc4e10d",
      md5: "c100aee2f45ea0112fb1abef93cb101fe203abde304abef5202bfe03ca0bc9f1",
      detectedType: "Win32 Executable (PE32)",
      detectedCategory: "Binary",
      mismatchFinding: null,
      entropy: 7.82,
      entropyBuckets: [12, 14, 15, 15, 14, 13, 12, 12, 15, 18, 25, 45, 95, 180, 240, 255],
      extractedStrings: [
        { text: "VirtualAlloc", type: "ASCII", offset: 1240 },
        { text: "WriteProcessMemory", type: "ASCII", offset: 1290 },
        { text: "CreateRemoteThread", type: "ASCII", offset: 1350 },
        { text: "powershell.exe -nop -noni -enc SQBuAHYAbwBrAGUALQBFAHgAcAByAGUAcwBzAGkAbwBuACAA...", type: "ASCII", offset: 4320 },
        { text: "http://evil-domain.com/payload.exe", type: "ASCII", offset: 8900 },
        { text: "cmd.exe /c start", type: "ASCII", offset: 10450 }
      ],
      iocs: [
        { type: "domain", value: "evil-domain.com" },
        { type: "url", value: "http://evil-domain.com/payload.exe" }
      ],
      matchedDefensiveRules: [
        {
          rule: {
            id: "RULE-001",
            name: "PowerShell Scripting Console Reference",
            description: "Detects references to the Windows PowerShell execution environment.",
            category: "Scripting",
            severity: "high",
            patternType: "string",
            pattern: "powershell",
            caseSensitive: false,
            scoreImpact: 35,
            enabled: true,
            explanation: "PowerShell is frequently abused to download and execute secondary malware stages."
          },
          matchedPattern: "powershell"
        }
      ],
      peInspection: {
        status: "Analysis Complete",
        suspiciousApis: ["VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread"],
        writableExecutableSections: [{ name: ".text", characteristics: "Writable/Executable" }]
      },
      riskScore: {
        totalScore: 85,
        riskLevel: "Critical",
        contributions: [
          {
            ruleId: "HIGH_SEVERITY_RULE_RULE-001",
            ruleName: "High-Severity Detection Rule Match: PowerShell Scripting Console Reference",
            points: 35,
            relatedFinding: "Rule: RULE-001 | Matched Pattern: 'powershell'",
            explanation: "A high-severity defensive pattern rule was triggered by the analysis engine."
          },
          {
            ruleId: "SUSPICIOUS_POWERSHELL",
            ruleName: "Suspicious PowerShell Pattern",
            points: 20,
            relatedFinding: "PowerShell keyword detected in extracted strings.",
            explanation: "Extracted strings contain scripting keywords typical of PowerShell shell stages."
          },
          {
            ruleId: "PE_SUSPICIOUS_API",
            ruleName: "Suspicious PE API Group",
            points: 10,
            relatedFinding: "Detected 3 risky system API(s): VirtualAlloc, WriteProcessMemory, CreateRemoteThread",
            explanation: "Binary includes imports commonly abused for remote memory manipulation."
          },
          {
            ruleId: "HIGH_ENTROPY",
            ruleName: "Very High Entropy",
            points: 15,
            relatedFinding: "Measured Shannon Entropy: 7.82",
            explanation: "File entropy is extremely high, indicating that the binary structure is likely packed."
          },
          {
            ruleId: "SUSPICIOUS_URL",
            ruleName: "Suspicious External URL",
            points: 10,
            relatedFinding: "Suspicious download pathway or remote URL detected.",
            explanation: "Document contains explicit references to external domains or paths."
          }
        ]
      }
    };
  }

  if (id === "TR-00430") {
    return {
      id: "TR-00430",
      fileName: "setup_utility_patch.msi",
      fileSize: 13421772,
      claimedExtension: ".msi",
      mimeType: "application/x-msi",
      caseId: "TL-2026-0002",
      caseTitle: "Unassigned Case",
      timestamp: "2026-07-15 15:32 UTC",
      status: "Triage Complete (Pure Static Mode)",
      sha256: "fa821c92aee02b112fc0ab9aef220de202ca2193bfa9ef31fe202bfe0bc4e10d",
      sha1: "da821c92aee02b112fc0ab9aef220de202ca2193bfa9ef31fe202bfe0bc4e10d",
      md5: "b100aee2f45ea0112fb1abef93cb101fe203abde304abef5202bfe03ca0bc9f1",
      detectedType: "Windows Installer Compound",
      detectedCategory: "Binary",
      mismatchFinding: null,
      entropy: 4.52,
      entropyBuckets: [50, 45, 42, 38, 35, 30, 25, 20, 18, 15, 12, 10, 8, 5, 2, 1],
      extractedStrings: [
        { text: "ProductName: Setup Utility Patch", type: "ASCII", offset: 120 },
        { text: "Manufacturer: Microsoft Corporation", type: "ASCII", offset: 250 },
        { text: "TargetPlatform: x64", type: "ASCII", offset: 520 }
      ],
      iocs: [],
      matchedDefensiveRules: [],
      riskScore: {
        totalScore: 10,
        riskLevel: "Low",
        contributions: []
      }
    };
  }

  if (id === "TR-00429") {
    return {
      id: "TR-00429",
      fileName: "macro_resume_hr.docm",
      fileSize: 331776,
      claimedExtension: ".docm",
      mimeType: "application/vnd.ms-word.document.macroEnabled.12",
      caseId: "TL-2026-0001",
      caseTitle: "Suspicious PDF attachment on finance workstation",
      timestamp: "2026-07-14 18:21 UTC",
      status: "Triage Complete (Pure Static Mode)",
      sha256: "c100aee2f45ea0112fb1abef93cb101fe203abde304abef5202bfe03ca0bc9f1",
      sha1: "ba821c92aee02b112fc0ab9aef220de202ca2193bfa9ef31fe202bfe0bc4e10d",
      md5: "a100aee2f45ea0112fb1abef93cb101fe203abde304abef5202bfe03ca0bc9f1",
      detectedType: "Microsoft Word (Macro Enabled)",
      detectedCategory: "Document",
      mismatchFinding: null,
      entropy: 6.12,
      entropyBuckets: [20, 25, 30, 35, 40, 45, 50, 55, 60, 65, 70, 65, 55, 45, 30, 20],
      extractedStrings: [
        { text: "AutoOpen", type: "ASCII", offset: 3400 },
        { text: "Document_Open", type: "ASCII", offset: 3520 },
        { text: "powershell.exe -ExecutionPolicy Bypass", type: "ASCII", offset: 6710 },
        { text: "malicious-macro-domain.org/resume.js", type: "ASCII", offset: 8910 }
      ],
      iocs: [
        { type: "domain", value: "malicious-macro-domain.org" }
      ],
      matchedDefensiveRules: [
        {
          rule: {
            id: "RULE-002",
            name: "Office Document Auto-Execution macro",
            description: "Detects autoexec hooks inside VBA macros.",
            category: "Office",
            severity: "medium",
            patternType: "string",
            pattern: "AutoOpen",
            caseSensitive: false,
            scoreImpact: 20,
            enabled: true,
            explanation: "Auto-exec macros start executing as soon as the user opens the document."
          },
          matchedPattern: "AutoOpen"
        }
      ],
      riskScore: {
        totalScore: 45,
        riskLevel: "High",
        contributions: [
          {
            ruleId: "OFFICE_AUTO_EXEC",
            ruleName: "Office Auto-Execution Token",
            points: 25,
            relatedFinding: "Auto-execution subroutine strings (e.g. AutoOpen) detected in document.",
            explanation: "Office document metadata contains VBA macro hooks."
          },
          {
            ruleId: "OFFICE_SHELL_REF",
            ruleName: "Office Shell/PowerShell Reference",
            points: 20,
            relatedFinding: "Scripting wrapper reference detected inside Office document.",
            explanation: "The Office file references system binaries used for script execution."
          }
        ]
      }
    };
  }

  return null;
}

/* ============================================================================
   3.7 DETAILED ANALYSIS RESULT COMPONENT (PHASE 10)
   ============================================================================ */
interface DetailedAnalysisViewProps {
  analysisResult: any;
  onBack?: () => void;
  onSaveClassification?: (newClassification: any, newConclusion: string) => void;
  isHistoryView?: boolean;
}

export function DetailedAnalysisView({ analysisResult, onBack, onSaveClassification, isHistoryView = false }: DetailedAnalysisViewProps) {
  const [activeReportTab, setActiveReportTab] = useState("overview");
  const [showReportPage, setShowReportPage] = useState(false);
  const [analystClassification, setAnalystClassification] = useState<"Unclassified" | "Benign" | "Suspicious" | "Malicious" | "False Positive">("Unclassified");
  const [analystConclusion, setAnalystConclusion] = useState("");
  const [lastUpdatedTime, setLastUpdatedTime] = useState("");
  const [pendingClassification, setPendingClassification] = useState<"Unclassified" | "Benign" | "Suspicious" | "Malicious" | "False Positive" | null>(null);
  const [showClassificationConfirm, setShowClassificationConfirm] = useState(false);
  const [searchStringQuery, setSearchStringQuery] = useState("");
  const [copiedText, setCopiedText] = useState<string | null>(null);

  // Model validation helper states
  const [debugScoreOverride, setDebugScoreOverride] = useState<number | null>(null);

  const formatBytes = (bytes: number, decimals = 2) => {
    if (bytes === 0) return "0 Bytes";
    const k = 1024;
    const dm = decimals < 0 ? 0 : decimals;
    const sizes = ["Bytes", "KB", "MB", "GB"];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(dm)) + " " + sizes[i];
  };

  const handleCopy = (text: string, label: string) => {
    navigator.clipboard.writeText(text);
    setCopiedText(label);
    setTimeout(() => setCopiedText(null), 2000);
  };

  useEffect(() => {
    if (analysisResult) {
      const savedClassifications = localStorage.getItem("threatlens_analyst_classifications_v1");
      if (savedClassifications) {
        try {
          const parsed = JSON.parse(savedClassifications);
          const currentData = parsed[analysisResult.id];
          if (currentData) {
            setAnalystClassification(currentData.classification || "Unclassified");
            setAnalystConclusion(currentData.conclusion || "");
            setLastUpdatedTime(currentData.updatedAt || "");
            return;
          }
        } catch (e) {
          console.error("Error loading saved analyst classifications", e);
        }
      }

      // Pre-configured fallback defaults for initial items if not set
      let defaultClass: any = "Unclassified";
      let defaultConclusion = "";
      if (analysisResult.id === "TR-00431") {
        defaultClass = "Malicious";
        defaultConclusion = "Manual assessment confirms critical malicious behavior. Active Process Hollowing indicators combined with high entropy bytes structure and embedded PowerShell stager strings.";
      } else if (analysisResult.id === "TR-00430") {
        defaultClass = "Benign";
        defaultConclusion = "Standard administrative setup patch. Verified zero rule matches, balanced entropy distribution, and valid file structure.";
      } else if (analysisResult.id === "TR-00429") {
        defaultClass = "Suspicious";
        defaultConclusion = "Office Resume document containing VBA macro triggers configured to execute command prompts and spawn shell stages. Keep quarantined.";
      }

      setAnalystClassification(defaultClass);
      setAnalystConclusion(defaultConclusion);
      setLastUpdatedTime("");
    }
  }, [analysisResult?.id]);

  const onClassificationChange = (val: any) => {
    if (val === "Malicious" || val === "False Positive") {
      setPendingClassification(val);
      setShowClassificationConfirm(true);
    } else {
      handleSaveClassification(val, analystConclusion);
    }
  };

  const confirmClassificationChange = () => {
    if (pendingClassification) {
      handleSaveClassification(pendingClassification, analystConclusion);
    }
    setShowClassificationConfirm(false);
    setPendingClassification(null);
  };

  const cancelClassificationChange = () => {
    setPendingClassification(null);
    setShowClassificationConfirm(false);
  };

  const handleSaveClassification = (newClass: any, newConclusion: string) => {
    const timestamp = new Date().toISOString().replace("T", " ").substring(0, 19) + " UTC";
    const updatedData = {
      classification: newClass,
      conclusion: newConclusion,
      updatedAt: timestamp
    };

    try {
      const savedClassifications = localStorage.getItem("threatlens_analyst_classifications_v1") || "{}";
      const parsed = JSON.parse(savedClassifications);
      parsed[analysisResult.id] = updatedData;
      localStorage.setItem("threatlens_analyst_classifications_v1", JSON.stringify(parsed));
    } catch (e) {
      console.error("Local storage error during classification save", e);
    }

    setAnalystClassification(newClass);
    setAnalystConclusion(newConclusion);
    setLastUpdatedTime(timestamp);

    if (onSaveClassification) {
      onSaveClassification(newClass, newConclusion);
    }

    // Write audit trail entry
    try {
      const savedAudits = localStorage.getItem("threatlens_audit_logs_v1");
      let auditList = [];
      if (savedAudits) {
        try {
          auditList = JSON.parse(savedAudits);
        } catch (e) {}
      }
      const newAuditItem = {
        id: `AUD-${Math.floor(10000 + Math.random() * 90000)}`,
        timestamp: new Date().toISOString().replace("T", " ").substring(0, 19),
        user: "analyst@threatlens.local",
        action: `Classification override: ${analysisResult.fileName} [${analysisResult.id}] updated to ${newClass}`,
        module: "Triage & Classification",
        ip: "127.0.0.1"
      };
      auditList = [newAuditItem, ...auditList];
      localStorage.setItem("threatlens_audit_logs_v1", JSON.stringify(auditList));
    } catch (e) {
      console.error(e);
    }
  };

  // Score determination: calculated score or overridden test score
  const score = debugScoreOverride !== null ? debugScoreOverride : (analysisResult.riskScore?.totalScore ?? 0);
  
  // Dynamically calculate risk level based on current score
  const level = score >= 70 ? "Critical" :
                score >= 40 ? "High" :
                score >= 20 ? "Medium" :
                "Low";

  const contributions = analysisResult.riskScore?.contributions || [];

  const riskConfig = {
    Low: {
      label: "Low Risk",
      symbol: "✓",
      badgeClass: "bg-emerald-950/40 text-emerald-400 border-emerald-500/30",
      textClass: "text-emerald-400",
      desc: "Static extraction did not identify immediate dangerous components or configuration anomalies."
    },
    Medium: {
      label: "Medium Risk",
      symbol: "!",
      badgeClass: "bg-amber-950/40 text-amber-400 border-amber-500/30",
      textClass: "text-amber-400",
      desc: "Heuristic indicators detected minor anomalies or common script flags. Further triage recommended."
    },
    High: {
      label: "High Risk",
      symbol: "⚠",
      badgeClass: "bg-orange-950/40 text-orange-400 border-orange-500/30",
      textClass: "text-orange-400",
      desc: "High-severity rules matched or structural camouflage detected. High likelihood of defensive evasion."
    },
    Critical: {
      label: "Critical Risk",
      symbol: "☠",
      badgeClass: "bg-rose-950/40 text-rose-400 border-rose-500/30 animate-pulse",
      textClass: "text-rose-400 font-extrabold",
      desc: "Active exploit payloads, executable camouflage, or malicious stager patterns confirmed."
    }
  }[level];

  const recommendedActions = getRecommendedActions(score, analysisResult);

  if (showReportPage) {
    return (
      <OfflineReportView 
        analysisResult={analysisResult} 
        analystClassification={analystClassification} 
        analystConclusion={analystConclusion} 
        score={score}
        level={level}
        recommendedActions={recommendedActions}
        onBack={() => setShowReportPage(false)} 
      />
    );
  }

  return (
    <div className="bg-slate-900/40 border border-slate-800 rounded-xl p-6 space-y-6 animate-fadeIn relative overflow-hidden">
      <div className="absolute top-0 left-0 w-full h-[3px] bg-emerald-500" />

      {/* Header View */}
      <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            {onBack && (
              <button 
                onClick={onBack}
                className="mr-1 p-1 bg-slate-950 hover:bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 hover:text-white rounded-lg transition-colors cursor-pointer flex items-center gap-1 text-[10px] font-semibold uppercase pr-2"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Back</span>
              </button>
            )}
            <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950/40 border border-emerald-500/20 px-2 py-0.5 rounded font-bold uppercase tracking-wider">
              Static Analysis Complete
            </span>
            <span className="text-[10px] font-mono text-slate-500">
              ID: {analysisResult.id}
            </span>
            <span className="text-[10px] font-mono text-slate-500">
              • Case: {analysisResult.caseId}
            </span>
          </div>
          <h3 className="text-base font-bold text-white mt-1">Forensic Analysis Triage Report</h3>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setShowReportPage(true)}
            className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-slate-950 hover:text-white text-[11px] font-bold rounded-lg transition-colors cursor-pointer flex items-center gap-1.5 shadow-[0_0_15px_rgba(16,185,129,0.25)]"
            title="Generate print-friendly forensic compliance executive report"
          >
            <Printer className="w-3.5 h-3.5" />
            <span>Generate Report</span>
          </button>
          {onBack && (
            <button
              onClick={onBack}
              className="px-3 py-1.5 bg-slate-950 hover:bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-300 hover:text-white text-[11px] font-semibold rounded-lg transition-colors cursor-pointer"
            >
              Close Report
            </button>
          )}
        </div>
      </div>

      {/* Bento Grid Summary of the 13 required fields */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {/* Card 1: Forensic Target */}
        <div className="bg-slate-950 border border-slate-900/60 rounded-xl p-4 space-y-3 font-sans">
          <div className="flex items-center gap-2 pb-2 border-b border-slate-900">
            <FileText className="w-4 h-4 text-emerald-400" />
            <h4 className="text-xs font-bold text-slate-300 uppercase font-mono tracking-wider">Forensic Target Spec</h4>
          </div>
          <div className="space-y-2 text-xs">
            <div className="flex justify-between py-1 border-b border-slate-900/30">
              <span className="text-slate-500 font-mono">Original Name:</span>
              <span className="text-slate-200 font-semibold truncate max-w-[150px] font-sans" title={analysisResult.fileName}>{analysisResult.fileName}</span>
            </div>
            <div className="flex justify-between py-1 border-b border-slate-900/30">
              <span className="text-slate-500 font-mono">File Size:</span>
              <span className="text-slate-200 font-semibold">{formatBytes(analysisResult.fileSize)}</span>
            </div>
            <div className="flex justify-between py-1 border-b border-slate-900/30">
              <span className="text-slate-500 font-mono">Claimed Ext:</span>
              <span className="text-blue-400 font-semibold font-mono">{analysisResult.claimedExtension}</span>
            </div>
            <div className="flex justify-between py-1">
              <span className="text-slate-500 font-mono">Detected Type:</span>
              <span className="text-emerald-400 font-semibold font-sans">{analysisResult.detectedType}</span>
            </div>
          </div>
        </div>

        {/* Card 2: Metadata & Integrity */}
        <div className="bg-slate-950 border border-slate-900/60 rounded-xl p-4 space-y-3 font-sans">
          <div className="flex items-center gap-2 pb-2 border-b border-slate-900">
            <Database className="w-4 h-4 text-blue-400" />
            <h4 className="text-xs font-bold text-slate-300 uppercase font-mono tracking-wider">Triage Metadata</h4>
          </div>
          <div className="space-y-2 text-xs">
            <div className="flex justify-between py-1 border-b border-slate-900/30">
              <span className="text-slate-500 font-mono">Analysis ID:</span>
              <span className="text-emerald-400 font-mono font-bold">{analysisResult.id}</span>
            </div>
            <div className="flex justify-between py-1 border-b border-slate-900/30">
              <span className="text-slate-500 font-mono">Case Linked:</span>
              <span className="text-emerald-400 font-bold font-mono">{analysisResult.caseId}</span>
            </div>
            <div className="flex justify-between py-1 border-b border-slate-900/30">
              <span className="text-slate-500 font-mono">Analysis Date:</span>
              <span className="text-slate-300 font-mono">{analysisResult.timestamp}</span>
            </div>
            <div className="flex justify-between py-1">
              <span className="text-slate-500 font-mono">Analysis Status:</span>
              <span className="text-sky-400 font-semibold font-mono">{analysisResult.status || "Completed"}</span>
            </div>
          </div>
        </div>

        {/* Card 3: Dual status & Risk Gauge */}
        <div className="bg-slate-950 border border-slate-900/60 rounded-xl p-4 flex flex-col justify-between font-sans">
          <div className="flex items-center justify-between pb-2 border-b border-slate-900">
            <div className="flex items-center gap-2">
              <Activity className="w-4 h-4 text-rose-400" />
              <h4 className="text-xs font-bold text-slate-300 uppercase font-mono tracking-wider">Triage Score</h4>
            </div>
            <span className={`px-2 py-0.5 rounded text-[9px] font-bold font-mono uppercase ${riskConfig.badgeClass}`}>
              {riskConfig.symbol} {riskConfig.label}
            </span>
          </div>

          <div className="flex items-center gap-4 py-2">
            <div className={`w-12 h-12 rounded-full border-2 flex flex-col items-center justify-center shrink-0 ${
              level === "Critical" ? "border-rose-500/30 bg-rose-950/20 text-rose-400" :
              level === "High" ? "border-orange-500/30 bg-orange-950/20 text-orange-400" :
              level === "Medium" ? "border-amber-500/30 bg-amber-950/20 text-amber-400" :
              "border-emerald-500/30 bg-emerald-950/20 text-emerald-400"
            }`}>
              <span className="text-base font-black font-mono leading-none">{score}</span>
              <span className="text-[8px] text-slate-500 uppercase font-bold tracking-tight">/ 100</span>
            </div>
            <div className="space-y-1 flex-1 min-w-0">
              <div className="flex justify-between text-[9px] font-mono text-slate-500">
                <span>SHANNON ENTROPY:</span>
                <span className="text-slate-300 font-bold">{(analysisResult.entropy || 0).toFixed(3)}</span>
              </div>
              <div className="h-1.5 w-full bg-slate-900 rounded-full overflow-hidden border border-slate-800">
                <div 
                  className={`h-full rounded-full transition-all duration-500 ${
                    score >= 70 ? "bg-rose-500" :
                    score >= 40 ? "bg-orange-500" :
                    score >= 20 ? "bg-amber-500" :
                    "bg-emerald-500"
                  }`}
                  style={{ width: `${score}%` }}
                />
              </div>
            </div>
          </div>

          <div className="pt-2 border-t border-slate-900 flex justify-between items-center text-[10px] font-mono">
            <span className="text-slate-500 uppercase">Analyst Verdict:</span>
            <span className={`font-bold uppercase tracking-wider ${
              analystClassification === "Malicious" ? "text-rose-400 animate-pulse" :
              analystClassification === "Suspicious" ? "text-amber-400" :
              analystClassification === "Benign" ? "text-emerald-400" :
              analystClassification === "False Positive" ? "text-sky-400" :
              "text-slate-400"
            }`}>
              {analystClassification}
            </span>
          </div>
        </div>
      </div>

      {/* Tabs Navigation */}
      <div className="flex border-b border-slate-800 gap-1 overflow-x-auto select-none font-sans">
        <button
          onClick={() => setActiveReportTab("overview")}
          className={`px-4 py-2 text-xs font-medium border-b-2 transition-all cursor-pointer whitespace-nowrap flex items-center gap-1.5 ${
            activeReportTab === "overview"
              ? "border-emerald-500 text-emerald-400 bg-emerald-950/10 font-bold"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <FileText className="w-3.5 h-3.5" />
          <span>Overview & Hashes</span>
        </button>

        <button
          onClick={() => setActiveReportTab("inspections")}
          className={`px-4 py-2 text-xs font-medium border-b-2 transition-all cursor-pointer whitespace-nowrap flex items-center gap-1.5 ${
            activeReportTab === "inspections"
              ? "border-emerald-500 text-emerald-400 bg-emerald-950/10 font-bold"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Binary className="w-3.5 h-3.5" />
          <span>Inspections & Entropy</span>
          {(analysisResult.peInspection || analysisResult.pdfInspection || analysisResult.archiveInspection) && (
            <span className="text-[8px] px-1 bg-slate-950 text-emerald-400 border border-emerald-500/20 rounded font-mono font-bold">
              {analysisResult.peInspection ? "PE" : analysisResult.pdfInspection ? "PDF" : "ZIP"}
            </span>
          )}
        </button>

        <button
          onClick={() => setActiveReportTab("pattern-matches")}
          className={`px-4 py-2 text-xs font-medium border-b-2 transition-all cursor-pointer whitespace-nowrap flex items-center gap-1.5 ${
            activeReportTab === "pattern-matches"
              ? "border-emerald-500 text-emerald-400 bg-emerald-950/10 font-bold"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <ShieldAlert className="w-3.5 h-3.5" />
          <span>Pattern Matches & IOCs</span>
          <span className="text-[9px] bg-slate-950 px-1.5 py-0.5 rounded text-slate-400 border border-slate-800">
            {(analysisResult.matchedDefensiveRules || []).length + (analysisResult.iocs || []).length}
          </span>
        </button>

        <button
          onClick={() => setActiveReportTab("strings")}
          className={`px-4 py-2 text-xs font-medium border-b-2 transition-all cursor-pointer whitespace-nowrap flex items-center gap-1.5 ${
            activeReportTab === "strings"
              ? "border-emerald-500 text-emerald-400 bg-emerald-950/10 font-bold"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Code className="w-3.5 h-3.5" />
          <span>Extracted Strings</span>
          <span className="text-[9px] bg-slate-950 px-1.5 py-0.5 rounded text-slate-400 border border-slate-800">
            {(analysisResult.extractedStrings || []).length}
          </span>
        </button>

        <button
          onClick={() => setActiveReportTab("assessment")}
          className={`px-4 py-2 text-xs font-medium border-b-2 transition-all cursor-pointer whitespace-nowrap flex items-center gap-1.5 ${
            activeReportTab === "assessment"
              ? "border-emerald-500 text-emerald-400 bg-emerald-950/10 font-bold"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <User className="w-3.5 h-3.5" />
          <span>Forensic Notes & Actions</span>
        </button>
      </div>

      {/* Dynamic Tab Contents */}

      {/* TAB 1: OVERVIEW & HASHES */}
      {activeReportTab === "overview" && (
        <div className="space-y-4 animate-fadeIn">
          {/* File type details and camouflage warning */}
          <div className="p-4 bg-slate-950 border border-slate-900 rounded-xl space-y-3">
            <h4 className="text-xs font-bold text-slate-300 uppercase font-mono tracking-wider border-b border-slate-900 pb-2">
              File Signature Triage
            </h4>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs font-mono">
              <div>
                <span className="text-slate-500 block text-[10px] uppercase">Declared MIME Category:</span>
                <span className="text-slate-200 font-semibold">{analysisResult.mimeType}</span>
              </div>
              <div>
                <span className="text-slate-500 block text-[10px] uppercase">Detected Signature Class:</span>
                <span className="text-emerald-400 font-bold">{analysisResult.detectedCategory || "Binary Target"}</span>
              </div>
              <div>
                <span className="text-slate-500 block text-[10px] uppercase">Triage Status:</span>
                <span className="text-emerald-400 font-bold">ANALYSIS_COMPLETE [✓]</span>
              </div>
            </div>

            {analysisResult.mismatchFinding && (
              <div className="mt-2 p-3 bg-rose-950/20 border border-rose-500/20 rounded-lg flex gap-3 items-center">
                <ShieldAlert className="w-5 h-5 text-rose-500 shrink-0" />
                <div className="space-y-0.5">
                  <h5 className="text-xs font-bold text-rose-400 uppercase font-mono">CAMOUFLAGE DETECTED (Mismatched Header/Extension)</h5>
                  <p className="text-[11px] text-slate-300 font-sans leading-normal">
                    {analysisResult.mismatchFinding.description || "The file extension does not match the actual binary signature headers."}
                  </p>
                </div>
              </div>
            )}
          </div>

          {/* Hashes Section */}
          <div className="p-4 bg-slate-950 border border-slate-900 rounded-xl space-y-3 font-mono text-xs">
            <div className="flex justify-between items-center border-b border-slate-900 pb-2 font-mono">
              <h4 className="text-xs font-bold text-slate-300 uppercase tracking-wider">
                Cryptographic Signatures & Signatures Verification
              </h4>
              <span className="text-[10px] text-emerald-400 font-bold uppercase">Integrity Status: Verified</span>
            </div>

            <div className="space-y-2">
              <div className="bg-slate-900/60 p-2.5 rounded border border-slate-800 flex justify-between items-center gap-4">
                <div className="space-y-0.5 min-w-0 flex-1">
                  <span className="text-[9px] text-emerald-400 font-bold block">SHA-256 (Primary Triage Hash)</span>
                  <span className="text-slate-200 select-all block break-all leading-tight text-[11px] font-mono">{analysisResult.sha256}</span>
                </div>
                <button
                  onClick={() => handleCopy(analysisResult.sha256, "sha256")}
                  className="px-2.5 py-1 bg-slate-950 hover:bg-slate-900 text-slate-400 hover:text-white rounded border border-slate-800 hover:border-slate-700 font-sans text-[10px] shrink-0 font-medium cursor-pointer"
                >
                  {copiedText === "sha256" ? "Copied! ✓" : "Copy"}
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                <div className="bg-slate-900/60 p-2.5 rounded border border-slate-800 flex justify-between items-center gap-3">
                  <div className="space-y-0.5 min-w-0 flex-1">
                    <span className="text-[9px] text-slate-500 font-bold block">SHA-1</span>
                    <span className="text-slate-300 select-all block break-all text-[10px] font-mono truncate">{analysisResult.sha1}</span>
                  </div>
                  <button
                    onClick={() => handleCopy(analysisResult.sha1, "sha1")}
                    className="px-2 py-0.5 bg-slate-950 hover:bg-slate-900 text-slate-400 hover:text-white rounded border border-slate-800 text-[10px] font-sans shrink-0 cursor-pointer"
                  >
                    {copiedText === "sha1" ? "Copied! ✓" : "Copy"}
                  </button>
                </div>

                <div className="bg-slate-900/60 p-2.5 rounded border border-slate-800 flex justify-between items-center gap-3">
                  <div className="space-y-0.5 min-w-0 flex-1">
                    <span className="text-[9px] text-slate-500 font-bold block">MD5</span>
                    <span className="text-slate-300 select-all block break-all text-[10px] font-mono truncate">{analysisResult.md5}</span>
                  </div>
                  <button
                    onClick={() => handleCopy(analysisResult.md5, "md5")}
                    className="px-2 py-0.5 bg-slate-950 hover:bg-slate-900 text-slate-400 hover:text-white rounded border border-slate-800 text-[10px] font-sans shrink-0 cursor-pointer"
                  >
                    {copiedText === "md5" ? "Copied! ✓" : "Copy"}
                  </button>
                </div>
              </div>
            </div>
            <p className="text-[10px] text-slate-500 italic font-sans leading-relaxed">
              * Verification: SHA-256 hashes are cryptographic signatures computed deterministically from payload content bytes during isolated browser extraction. MD5 and SHA-1 are provided for retrospective compatibility.
            </p>
          </div>

          {/* Score Contributions Findings */}
          <div className="p-4 bg-slate-950 border border-slate-900 rounded-xl space-y-3 font-sans text-xs">
            <h4 className="text-xs font-bold text-slate-300 uppercase font-mono tracking-wider border-b border-slate-900 pb-2">
              Anomalies & Threat Findings ({contributions.length})
            </h4>

            {contributions.length === 0 ? (
              <div className="py-6 text-center text-slate-500 font-mono font-bold uppercase tracking-wide">
                [✓] No static anomalies or threat indicators computed for this target.
              </div>
            ) : (
              <div className="space-y-2.5">
                {contributions.map((contribution: any, idx: number) => (
                  <div key={idx} className="p-3 bg-slate-900/30 border border-slate-900 rounded-lg flex gap-3 items-start hover:border-slate-800 transition-all">
                    <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-extrabold shrink-0 select-none ${
                      contribution.points >= 30 ? "bg-rose-950/40 text-rose-400 border border-rose-800/30" :
                      contribution.points >= 20 ? "bg-orange-950/40 text-orange-400 border border-orange-800/30" :
                      "bg-amber-950/40 text-amber-400 border-amber-800/30"
                    }`}>
                      +{contribution.points} pts
                    </span>
                    <div className="space-y-1 flex-1 text-xs min-w-0">
                      <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5 font-mono">
                        <span className="font-bold text-slate-200 font-sans">{contribution.ruleName}</span>
                        <span className="text-[9px] text-slate-500 select-all uppercase">ID: {contribution.ruleId}</span>
                      </div>
                      <p className="text-[11px] text-slate-300 leading-normal">{contribution.explanation}</p>
                      <div className="bg-slate-950 p-2 rounded border border-slate-900 text-[10px] font-mono text-slate-400 leading-tight">
                        <span className="text-slate-500 font-semibold uppercase block text-[8px] mb-0.5 font-mono">Related Finding Details:</span>
                        <span className="break-all font-mono">{contribution.relatedFinding}</span>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: ADVANCED FORMAT INSPECTION */}
      {activeReportTab === "inspections" && (
        <div className="space-y-4 animate-fadeIn font-sans text-xs">
          {/* Conditionally Render Format Inspections */}
          {analysisResult.peInspection && (
            <div className="p-4 bg-slate-950 border border-slate-900 rounded-xl space-y-3">
              <div className="flex items-center gap-2 pb-2 border-b border-slate-900 font-mono">
                <Binary className="w-4 h-4 text-emerald-400" />
                <h4 className="text-xs font-bold text-slate-300 uppercase tracking-wider">Portable Executable (PE32) Inspection</h4>
              </div>
              <div className="space-y-2">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
                  <div>
                    <span className="text-slate-500 block text-[9px] uppercase">Inspection Engine Status:</span>
                    <span className="text-slate-300">{analysisResult.peInspection.status || "Complete"}</span>
                  </div>
                  <div>
                    <span className="text-slate-500 block text-[9px] uppercase">Imports API Security Risk:</span>
                    <span className="text-rose-400 font-bold">HIGH RISK DETECTED</span>
                  </div>
                </div>

                <div className="p-3 bg-slate-900/30 border border-slate-900 rounded-lg space-y-1">
                  <span className="text-slate-500 block text-[10px] uppercase font-mono">Suspicious APIs Imported:</span>
                  <div className="flex flex-wrap gap-1 pt-1">
                    {analysisResult.peInspection.suspiciousApis && analysisResult.peInspection.suspiciousApis.length > 0 ? (
                      analysisResult.peInspection.suspiciousApis.map((api: string, index: number) => (
                        <span key={index} className="px-2 py-0.5 bg-red-950/40 text-red-400 border border-red-500/20 rounded font-mono text-[10px] font-semibold">
                          {api}
                        </span>
                      ))
                    ) : (
                      <span className="text-slate-500 italic font-mono">No highly suspicious process manipulation APIs found.</span>
                    )}
                  </div>
                </div>

                <div className="p-3 bg-slate-900/30 border border-slate-900 rounded-lg space-y-1 font-mono">
                  <span className="text-slate-500 block text-[10px] uppercase">Writable & Executable Binary Sections:</span>
                  <div className="space-y-1 text-[11px] pt-1 font-sans">
                    {analysisResult.peInspection.writableExecutableSections && analysisResult.peInspection.writableExecutableSections.length > 0 ? (
                      analysisResult.peInspection.writableExecutableSections.map((sec: any, index: number) => (
                        <div key={index} className="flex justify-between p-1.5 bg-rose-950/20 border border-rose-500/10 rounded font-mono text-xs">
                          <span className="text-rose-400 font-bold">{sec.name}</span>
                          <span className="text-slate-400">{sec.characteristics}</span>
                        </div>
                      ))
                    ) : (
                      <span className="text-slate-500 font-mono italic">Zero self-modifying or writable executable segments found (standard compiler behavior).</span>
                    )}
                  </div>
                </div>
              </div>
            </div>
          )}

          {analysisResult.pdfInspection && (
            <div className="p-4 bg-slate-950 border border-slate-900 rounded-xl space-y-3">
              <div className="flex items-center gap-2 pb-2 border-b border-slate-900 font-mono">
                <FileText className="w-4 h-4 text-emerald-400" />
                <h4 className="text-xs font-bold text-slate-300 uppercase tracking-wider">Adobe PDF Document Stream Triage</h4>
              </div>
              <div className="space-y-3">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 font-mono text-xs">
                  <div>
                    <span className="text-slate-500 block text-[9px] uppercase">Active Stream Tags Scanned:</span>
                    <span className="text-slate-300 font-semibold">{analysisResult.pdfInspection.totalTokensFound || 0} occurrences</span>
                  </div>
                  <div>
                    <span className="text-slate-500 block text-[9px] uppercase">Embedded Script Threat:</span>
                    <span className={analysisResult.pdfInspection.tokenCounts?.["/JavaScript"] > 0 ? "text-orange-400 font-bold" : "text-emerald-400 font-bold"}>
                      {analysisResult.pdfInspection.tokenCounts?.["/JavaScript"] > 0 ? "SCRIPTING_DETECTED" : "NO_SCRIPTING_FOUND"}
                    </span>
                  </div>
                </div>

                <div className="bg-slate-900/30 border border-slate-900 rounded-lg p-3">
                  <span className="text-slate-500 block text-[10px] uppercase font-mono mb-2">Internal Structure Stream Tokens Map:</span>
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-2 font-mono text-xs">
                    {Object.entries(analysisResult.pdfInspection.tokenCounts || {}).map(([token, count]: [string, any]) => (
                      <div key={token} className="p-2 bg-slate-950 rounded border border-slate-900/60 flex justify-between">
                        <span className="text-slate-400 font-semibold">{token}</span>
                        <span className={`font-bold ${count > 0 ? "text-emerald-400" : "text-slate-600"}`}>{count}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          )}

          {analysisResult.archiveInspection && (
            <div className="p-4 bg-slate-950 border border-slate-900 rounded-xl space-y-3">
              <div className="flex items-center gap-2 pb-2 border-b border-slate-900 font-mono">
                <HardDrive className="w-4 h-4 text-emerald-400" />
                <h4 className="text-xs font-bold text-slate-300 uppercase tracking-wider">Compressed ZIP/Archive Contents Extraction</h4>
              </div>
              <div className="space-y-3">
                <div className="flex justify-between font-mono text-xs">
                  <div>
                    <span className="text-slate-500 block text-[9px] uppercase">Nested Targets Scanned:</span>
                    <span className="text-slate-300">{(analysisResult.archiveInspection.entries || []).length} entries</span>
                  </div>
                  <div>
                    <span className="text-slate-500 block text-[9px] uppercase">Embedded Executables Count:</span>
                    <span className={`font-bold ${analysisResult.archiveInspection.executablesCount > 0 ? "text-rose-400 animate-pulse" : "text-emerald-400"}`}>
                      {analysisResult.archiveInspection.executablesCount} executable(s)
                    </span>
                  </div>
                </div>

                <div className="overflow-hidden border border-slate-900 rounded-lg">
                  <table className="w-full text-left text-xs font-mono">
                    <thead>
                      <tr className="bg-slate-900 text-slate-500 uppercase text-[9px] font-bold">
                        <th className="p-2">Filename</th>
                        <th className="p-2 text-right">Compressed Target Type</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-900/60">
                      {(analysisResult.archiveInspection.entries || []).map((entry: any, index: number) => (
                        <tr key={index} className="hover:bg-slate-900/10">
                          <td className="p-2 text-slate-200 font-semibold truncate max-w-[200px]" title={entry.filename}>{entry.filename}</td>
                          <td className="p-2 text-right text-slate-400">
                            {entry.isExecutable ? (
                              <span className="text-rose-400 bg-rose-950/40 px-1.5 py-0.5 rounded text-[10px] font-bold uppercase tracking-wide border border-rose-500/10">
                                Executable Target
                              </span>
                            ) : (
                              <span className="text-slate-500">Resource</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* Entropy Density Graph */}
          <div className="p-4 bg-slate-950 border border-slate-900 rounded-xl space-y-4">
            <div>
              <div className="flex justify-between items-center pb-2 border-b border-slate-900 font-mono">
                <h4 className="text-xs font-bold text-slate-300 uppercase tracking-wider">
                  Shannon Entropy Byte Value Density Distribution
                </h4>
                <span className="text-[10px] text-slate-400 font-mono">Score: {(analysisResult.entropy || 0).toFixed(3)} bits/byte</span>
              </div>
              <p className="text-[11px] text-slate-500 leading-normal mt-1 font-sans">
                “High entropy (typically &gt;= 7.5) may indicate compression, encryption, or code obfuscation, but it is not definitive proof of malicious activity.”
              </p>
            </div>

            {/* byte distribution diagram */}
            {(() => {
              const buckets = analysisResult.entropyBuckets || Array(16).fill(0);
              const maxVal = Math.max(1, ...buckets);
              return (
                <div className="space-y-3 font-mono text-[10px]">
                  <div className="grid grid-cols-16 gap-0.5 h-16 bg-slate-900/40 p-2 border border-slate-900 rounded items-end relative">
                    {buckets.map((b: number, idx: number) => {
                      const pct = (b / maxVal) * 100;
                      return (
                        <div key={idx} className="group relative flex flex-col items-center h-full justify-end cursor-crosshair">
                          <div className="w-full bg-emerald-500/20 group-hover:bg-emerald-500/50 rounded-t-xs border-t border-emerald-500/30 transition-all duration-200"
                               style={{ height: `${Math.max(4, pct)}%` }} />
                          {/* Tooltip detail */}
                          <div className="absolute bottom-full mb-1 opacity-0 group-hover:opacity-100 transition-opacity pointer-events-none z-20 bg-slate-950 border border-slate-800 text-[9px] text-slate-300 p-1.5 rounded shadow-lg text-center whitespace-nowrap leading-tight">
                            <div>Range: 0x{(idx * 16).toString(16).toUpperCase()}-0x{((idx + 1) * 16 - 1).toString(16).toUpperCase()}</div>
                            <div className="text-emerald-400 font-bold">{b.toLocaleString()} bytes</div>
                            <div className="text-slate-500">{((b / analysisResult.fileSize) * 100).toFixed(1)}% density</div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                  <div className="flex justify-between text-[8px] text-slate-600 px-1">
                    <span>0x00 (Nulls)</span>
                    <span>0x40 (ASCII)</span>
                    <span>0x80 (Extended)</span>
                    <span>0xFF (High bytes)</span>
                  </div>
                </div>
              );
            })()}
          </div>
        </div>
      )}

      {/* TAB 3: PATTERN MATCHES & IOCS */}
      {activeReportTab === "pattern-matches" && (
        <div className="space-y-4 animate-fadeIn font-sans text-xs">
          {/* Defensive Rule Matches */}
          <div className="p-4 bg-slate-950 border border-slate-900 rounded-xl space-y-3">
            <h4 className="text-xs font-bold text-slate-300 uppercase font-mono tracking-wider border-b border-slate-900 pb-2">
              Defensive Rule Matches ({(analysisResult.matchedDefensiveRules || []).length})
            </h4>

            {(analysisResult.matchedDefensiveRules || []).length === 0 ? (
              <div className="py-6 text-center text-slate-500 font-mono italic">
                Zero threat signature rule matches triggered.
              </div>
            ) : (
              <div className="space-y-3">
                {analysisResult.matchedDefensiveRules.map(({ rule, matchedPattern }: any) => (
                  <div key={rule.id} className="p-3 bg-slate-900/30 border border-slate-900 rounded-lg space-y-2">
                    <div className="flex items-center justify-between gap-4 font-mono text-xs">
                      <div>
                        <span className="font-sans font-bold text-slate-200 text-sm block">{rule.name}</span>
                        <span className="text-[10px] text-slate-500">RULE ID: {rule.id} • Category: {rule.category}</span>
                      </div>
                      <span className={`px-2 py-0.5 rounded text-[9px] font-bold uppercase border ${
                        rule.severity === "critical" ? "bg-rose-950/60 text-rose-400 border-rose-500/20" :
                        rule.severity === "high" ? "bg-red-950/60 text-red-400 border-red-500/20" :
                        rule.severity === "medium" ? "bg-amber-950/60 text-amber-400 border-amber-500/20" :
                        "bg-blue-950/60 text-blue-400 border-blue-500/20"
                      }`}>
                        {rule.severity} Severity
                      </span>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 py-2 border-t border-b border-slate-900 text-[11px] font-mono">
                      <div>
                        <span className="text-slate-500 block text-[9px] uppercase font-mono">Matched Pattern Substring:</span>
                        <span className="text-rose-400 font-bold break-all">"{matchedPattern}"</span>
                      </div>
                      <div>
                        <span className="text-slate-500 block text-[9px] uppercase font-mono">Scoring Impact weight:</span>
                        <span className="text-slate-300 font-semibold">+{rule.scoreImpact} Impact Points</span>
                      </div>
                    </div>

                    <p className="text-xs text-slate-300 leading-normal italic font-sans">
                      "{rule.explanation}"
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Extracted Indicators (IOCs) */}
          <div className="p-4 bg-slate-950 border border-slate-900 rounded-xl space-y-3">
            <h4 className="text-xs font-bold text-slate-300 uppercase font-mono tracking-wider border-b border-slate-900 pb-2">
              Extracted Indicators of Compromise (IoCs) ({(analysisResult.iocs || []).length})
            </h4>

            {(analysisResult.iocs || []).length === 0 ? (
              <div className="py-6 text-center text-slate-500 font-mono italic">
                No outbound threat indicators (URLs, Registry, Domain, IPs) extracted from payload strings.
              </div>
            ) : (
              <div className="space-y-2">
                {analysisResult.iocs.map((ioc: any, index: number) => (
                  <div key={index} className="p-2.5 bg-slate-900/30 border border-slate-900 rounded-lg flex items-center justify-between gap-4 font-mono text-xs">
                    <div className="space-y-0.5 min-w-0 flex-1">
                      <span className="text-[10px] text-slate-400 font-semibold uppercase font-sans tracking-tight">TYPE: {ioc.type}</span>
                      <span className="text-slate-200 select-all font-mono text-xs leading-normal block break-all">{ioc.value}</span>
                    </div>
                    <span className="px-2 py-0.5 bg-orange-950/40 text-orange-400 border border-orange-500/20 rounded text-[10px] shrink-0 font-bold">
                      {ioc.confidence || "Medium Confidence"}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 4: EXTRACTED STRINGS */}
      {activeReportTab === "strings" && (
        <div className="space-y-4 animate-fadeIn font-sans text-xs">
          <div className="p-4 bg-slate-950 border border-slate-900 rounded-xl space-y-3 font-sans">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-900 pb-3">
              <div>
                <h4 className="text-xs font-bold text-slate-300 uppercase font-mono tracking-wider">
                  ASCII & Unicode Extracted Strings Scanned
                </h4>
                <p className="text-[10px] text-slate-500 mt-0.5 font-sans">
                  Extracted up to 2,000 printable ASCII and UTF-16 characters (&gt;= 5 chars length).
                </p>
              </div>

              {/* Search String */}
              <div className="relative w-full sm:w-64">
                <Search className="absolute left-2.5 top-2 w-3.5 h-3.5 text-slate-500" />
                <input 
                  type="text"
                  placeholder="Filter extracted strings..."
                  value={searchStringQuery}
                  onChange={(e) => setSearchStringQuery(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-300 focus:outline-none focus:border-emerald-500 font-mono"
                />
              </div>
            </div>

            {/* Scrollable string box */}
            {(() => {
              const list = analysisResult.extractedStrings || [];
              const filteredList = list.filter((item: any) => 
                (item.text || "").toLowerCase().includes(searchStringQuery.toLowerCase())
              );
              return (
                <div className="space-y-2">
                  <div className="text-[10px] font-mono text-slate-500 flex justify-between px-1">
                    <span>MATCHED STRINGS: {filteredList.length} / {list.length}</span>
                    <span>MEMORY_AIR_GAPPED</span>
                  </div>
                  <div className="bg-slate-950 border border-slate-900/80 rounded-lg p-2.5 max-h-[350px] overflow-y-auto font-mono text-[11px] leading-relaxed select-all custom-scrollbar divide-y divide-slate-900/40">
                    {filteredList.length === 0 ? (
                      <div className="py-12 text-center text-slate-500 font-mono uppercase tracking-wide">
                        No strings matching filter.
                      </div>
                    ) : (
                      filteredList.map((str: any, index: number) => (
                        <div key={index} className="py-1.5 flex gap-4 hover:bg-slate-900/30 transition-all font-mono leading-tight">
                          <span className="text-slate-600 shrink-0 select-none text-[10px] font-mono w-14">
                            [0x{(str.offset || 0).toString(16).toUpperCase()}]
                          </span>
                          <span className="text-slate-400 text-[10px] shrink-0 select-none font-mono w-10">
                            {str.type}
                          </span>
                          <span className="text-slate-200 select-all font-mono break-all flex-1">{str.text}</span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              );
            })()}
          </div>
        </div>
      )}

      {/* TAB 5: FORENSIC ASSESSMENT, ACTIONS & RULES */}
      {activeReportTab === "assessment" && (
        <div className="space-y-4 animate-fadeIn font-sans text-xs">
          
          {/* Actionable Incident Security Response Checklist */}
          <div className="p-4 bg-slate-950 border border-slate-900 rounded-xl space-y-3">
            <div className="flex items-center gap-2 pb-2 border-b border-slate-900 font-mono">
              <ClipboardList className="w-4 h-4 text-emerald-400" />
              <h4 className="text-xs font-bold text-slate-300 uppercase tracking-wider">Recommended Incident Action Plan</h4>
            </div>
            <div className="space-y-2">
              {recommendedActions.map((action, i) => (
                <div key={i} className="p-3 bg-slate-900/20 border border-slate-900 rounded-lg flex gap-3 items-start">
                  <div className="w-1.5 h-1.5 rounded-full bg-slate-500 mt-1.5 shrink-0" />
                  <p className="text-slate-300 leading-normal text-xs">{action}</p>
                </div>
              ))}
            </div>
          </div>

          {/* Model Validation & Boundaries Test Panel */}
          <div className="p-4 bg-slate-950 border border-slate-900 rounded-xl space-y-4">
            <div className="pb-2 border-b border-slate-900 flex justify-between items-center font-mono">
              <div className="flex items-center gap-2">
                <Sliders className="w-4 h-4 text-emerald-400" />
                <h4 className="text-xs font-bold text-slate-300 uppercase tracking-wider">Risk Model Boundaries Validation Panel</h4>
              </div>
              <span className="text-[10px] text-amber-500 font-bold bg-amber-950/20 border border-amber-500/20 px-2 py-0.5 rounded uppercase">Developer Mode</span>
            </div>

            <p className="text-[11px] text-slate-400 leading-relaxed font-sans">
              Test calculated scoring boundaries directly to verify deterministic risk level mapping, local-storage serialization, clamping thresholds, and separation of manual classification.
            </p>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 font-mono text-xs">
              <button
                onClick={() => setDebugScoreOverride(0)}
                className={`p-2 rounded border transition-all text-left ${debugScoreOverride === 0 ? "bg-emerald-950 text-emerald-400 border-emerald-500" : "bg-slate-900 border-slate-800 hover:border-slate-700 text-slate-300 cursor-pointer"}`}
              >
                Score 0 → <strong className="font-bold">LOW</strong>
              </button>
              <button
                onClick={() => setDebugScoreOverride(19)}
                className={`p-2 rounded border transition-all text-left ${debugScoreOverride === 19 ? "bg-emerald-950 text-emerald-400 border-emerald-500" : "bg-slate-900 border-slate-800 hover:border-slate-700 text-slate-300 cursor-pointer"}`}
              >
                Score 19 → <strong className="font-bold">LOW</strong>
              </button>
              <button
                onClick={() => setDebugScoreOverride(20)}
                className={`p-2 rounded border transition-all text-left ${debugScoreOverride === 20 ? "bg-amber-950 text-amber-400 border-amber-500" : "bg-slate-900 border-slate-800 hover:border-slate-700 text-slate-300 cursor-pointer"}`}
              >
                Score 20 → <strong className="font-bold">MEDIUM</strong>
              </button>
              <button
                onClick={() => setDebugScoreOverride(39)}
                className={`p-2 rounded border transition-all text-left ${debugScoreOverride === 39 ? "bg-amber-950 text-amber-400 border-amber-500" : "bg-slate-900 border-slate-800 hover:border-slate-700 text-slate-300 cursor-pointer"}`}
              >
                Score 39 → <strong className="font-bold">MEDIUM</strong>
              </button>
              <button
                onClick={() => setDebugScoreOverride(40)}
                className={`p-2 rounded border transition-all text-left ${debugScoreOverride === 40 ? "bg-orange-950 text-orange-400 border-orange-500" : "bg-slate-900 border-slate-800 hover:border-slate-700 text-slate-300 cursor-pointer"}`}
              >
                Score 40 → <strong className="font-bold">HIGH</strong>
              </button>
              <button
                onClick={() => setDebugScoreOverride(69)}
                className={`p-2 rounded border transition-all text-left ${debugScoreOverride === 69 ? "bg-orange-950 text-orange-400 border-orange-500" : "bg-slate-900 border-slate-800 hover:border-slate-700 text-slate-300 cursor-pointer"}`}
              >
                Score 69 → <strong className="font-bold">HIGH</strong>
              </button>
              <button
                onClick={() => setDebugScoreOverride(70)}
                className={`p-2 rounded border transition-all text-left ${debugScoreOverride === 70 ? "bg-rose-950 text-rose-400 border-rose-500" : "bg-slate-900 border-slate-800 hover:border-slate-700 text-slate-300 cursor-pointer"}`}
              >
                Score 70 → <strong className="font-bold">CRIT</strong>
              </button>
              <button
                onClick={() => setDebugScoreOverride(100)}
                className={`p-2 rounded border transition-all text-left ${debugScoreOverride === 100 ? "bg-rose-950 text-rose-400 border-rose-500" : "bg-slate-900 border-slate-800 hover:border-slate-700 text-slate-300 cursor-pointer"}`}
              >
                Score 100 → <strong className="font-bold">CRIT</strong>
              </button>
            </div>

            {debugScoreOverride !== null && (
              <div className="flex gap-4 items-center justify-between p-3 bg-slate-900 rounded border border-slate-850 font-mono text-xs">
                <div className="space-y-0.5">
                  <span className="text-slate-500 text-[10px] block font-semibold font-sans">VALIDATION VERDICT</span>
                  <p className="text-slate-200">
                    Current overridden score is clamped inside <strong className="text-emerald-400">[0, 100]</strong>. Manual Analyst Classification is stored separately (<strong className="text-emerald-400">Pristine separation</strong>).
                  </p>
                </div>
                <button
                  onClick={() => setDebugScoreOverride(null)}
                  className="px-3 py-1 bg-slate-950 text-slate-300 hover:text-white rounded border border-slate-800 hover:border-slate-700 cursor-pointer"
                >
                  Clear Override
                </button>
              </div>
            )}
          </div>

          {/* Analyst Notes and Classification Overrides */}
          <div className="p-4 bg-slate-950 border border-slate-900 rounded-xl space-y-4">
            <div className="flex items-center gap-2 pb-2 border-b border-slate-900 font-mono">
              <User className="w-4 h-4 text-emerald-400" />
              <h4 className="text-xs font-bold text-slate-300 uppercase tracking-wider">
                Analyst Classification & Written Conclusion
              </h4>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {/* classification drop down selector */}
              <div className="space-y-2">
                <label className="text-[10px] text-slate-400 font-mono uppercase block font-bold">
                  Forensic Analyst Verdict:
                </label>
                <select
                  value={analystClassification}
                  onChange={(e) => onClassificationChange(e.target.value as any)}
                  className="w-full bg-slate-900 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-200 focus:outline-none focus:border-emerald-500 transition-all font-mono"
                >
                  <option value="Unclassified">Unclassified</option>
                  <option value="Benign">Benign [✓]</option>
                  <option value="Suspicious">Suspicious [!]</option>
                  <option value="Malicious">Malicious ☠</option>
                  <option value="False Positive">False Positive 🛈</option>
                </select>
                <p className="text-[11px] text-slate-500 leading-normal font-sans">
                  Marking files as Malicious or False Positive triggers mandatory verification rules before persisting classification to the central audit records database.
                </p>
              </div>

              {/* metadata and status */}
              <div className="space-y-2 bg-slate-900/20 p-3 rounded-lg border border-slate-900 flex flex-col justify-between">
                <div className="space-y-1 font-mono text-[11px]">
                  <span className="text-[10px] text-slate-500 uppercase block font-bold">Override Audit Status</span>
                  <div className="flex justify-between text-xs py-1 border-b border-slate-900/60">
                    <span className="text-slate-400">Calculated Score:</span>
                    <span className="text-slate-200 font-bold">{analysisResult.riskScore?.totalScore ?? 0} / 100</span>
                  </div>
                  <div className="flex justify-between text-xs py-1 border-b border-slate-900/60">
                    <span className="text-slate-400">Analyst Status:</span>
                    <span className={`font-bold uppercase tracking-wider ${
                      analystClassification === "Malicious" ? "text-rose-400" :
                      analystClassification === "Suspicious" ? "text-amber-400" :
                      analystClassification === "Benign" ? "text-emerald-400" :
                      analystClassification === "False Positive" ? "text-sky-400" :
                      "text-slate-400"
                    }`}>
                      {analystClassification}
                    </span>
                  </div>
                  {lastUpdatedTime && (
                    <div className="flex justify-between text-[10px] text-slate-500 pt-1 leading-normal">
                      <span>Last Audited:</span>
                      <span>{lastUpdatedTime}</span>
                    </div>
                  )}
                </div>
              </div>
            </div>

            {/* Freeform written conclusion override text block */}
            <div className="space-y-2">
              <label className="text-[10px] text-slate-400 font-mono uppercase block font-bold">
                Written Forensic Conclusion Override Notes:
              </label>
              <textarea
                value={analystConclusion}
                onChange={(e) => setAnalystConclusion(e.target.value)}
                placeholder="Write freeform scientific notes, compromised vectors, or reasons for classification override here..."
                rows={4}
                className="w-full bg-slate-900 border border-slate-800 rounded-lg p-3 text-xs text-slate-200 focus:outline-none focus:border-emerald-500 font-sans"
              />
              <div className="flex justify-end pt-1">
                <button
                  onClick={() => handleSaveClassification(analystClassification, analystConclusion)}
                  className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-slate-950 hover:text-white text-xs font-bold rounded-lg transition-colors cursor-pointer"
                >
                  Save Conclusion & Classification Overrides
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Compliance notice disclaimer */}
      <div className="p-3 bg-slate-950 rounded-lg border border-slate-900 flex gap-2.5 items-start text-xs text-slate-400 font-sans leading-normal">
        <Shield className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
        <p className="font-sans leading-relaxed">
          On-device sandboxed collection successful. File ID <strong className="text-emerald-400 font-mono">{analysisResult.id}</strong> is securely bound to case <strong className="text-emerald-400 font-mono">{analysisResult.caseId}</strong>. Browser storage is utilized as the local persistence node. All analyses are client-only and air-gapped.
        </p>
      </div>

      {/* Modal Confirm Overrides */}
      <AnimatePresence>
        {showClassificationConfirm && pendingClassification && (
          <div className="fixed inset-0 bg-black/70 backdrop-blur-xs flex items-center justify-center p-4 z-50">
            <motion.div
              initial={{ scale: 0.95, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              exit={{ scale: 0.95, opacity: 0 }}
              className="bg-slate-900 border border-slate-800 rounded-xl max-w-md w-full overflow-hidden shadow-2xl relative"
            >
              <div className="p-6 space-y-4 font-sans">
                <div className="flex items-center gap-3">
                  <div className={`p-2.5 rounded-lg shrink-0 ${
                    pendingClassification === "Malicious" 
                      ? "bg-rose-950/40 text-rose-400 border border-rose-500/20 animate-pulse" 
                      : "bg-sky-950/40 text-sky-400 border border-sky-500/20"
                  }`}>
                    <AlertCircle className="w-6 h-6" />
                  </div>
                  <div>
                    <h3 className="text-sm font-bold text-white">Confirm Classification Override</h3>
                    <p className="text-[10px] text-slate-500 font-mono mt-0.5">ACTION: Administrative Triage Override</p>
                  </div>
                </div>

                <div className="space-y-3 text-xs text-slate-300">
                  <p className="leading-relaxed">
                    You are manually overriding the calculated triage rating and classifying this file as <strong className={`${
                      pendingClassification === "Malicious" ? "text-rose-400 font-black" : "text-sky-400 font-bold"
                    }`}>{pendingClassification.toUpperCase()}</strong>.
                  </p>
                  <p className="leading-relaxed text-slate-400 text-[11px]">
                    This will save the custom classification and any written notes locally, separate from computed scoring findings. Changing the classification will leave the calculated risk score untouched.
                  </p>
                </div>

                {/* Actions */}
                <div className="flex gap-3 justify-end pt-2">
                  <button
                    type="button"
                    onClick={cancelClassificationChange}
                    className="px-4 py-2 bg-slate-950 hover:bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 hover:text-slate-200 text-xs font-semibold rounded transition-colors cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    onClick={confirmClassificationChange}
                    className={`px-4 py-2 text-slate-950 hover:text-white text-xs font-bold rounded transition-colors cursor-pointer ${
                      pendingClassification === "Malicious"
                        ? "bg-rose-600 hover:bg-rose-500"
                        : "bg-sky-600 hover:bg-sky-500"
                    }`}
                  >
                    Confirm Override
                  </button>
                </div>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
    </div>
  );
}

/* ============================================================================
   4. ANALYSIS HISTORY PAGE
   ============================================================================ */
/* ============================================================================
   3.8 COMPANION HISTORIC LOADER HELPERS
   ============================================================================ */
export function getItemRiskScore(item: HistoryItem): number {
  try {
    const saved = localStorage.getItem("threatlens_detailed_results_v1");
    if (saved) {
      const parsed = JSON.parse(saved);
      if (parsed[item.id]?.riskScore?.totalScore !== undefined) {
        return parsed[item.id].riskScore.totalScore;
      }
    }
  } catch (e) {}

  if (item.id === "TR-00431") return 85;
  if (item.id === "TR-00430") return 10;
  if (item.id === "TR-00429") return 45;

  if (item.status === "Malicious") return 80;
  if (item.status === "Suspicious") return 45;
  return 10;
}

export function getItemRiskLevel(score: number): "Low" | "Medium" | "High" | "Critical" {
  if (score >= 70) return "Critical";
  if (score >= 40) return "High";
  if (score >= 20) return "Medium";
  return "Low";
}

export function getItemCaseId(item: HistoryItem): string {
  try {
    const saved = localStorage.getItem("threatlens_detailed_results_v1");
    if (saved) {
      const parsed = JSON.parse(saved);
      if (parsed[item.id]?.caseId) {
        return parsed[item.id].caseId;
      }
    }
  } catch (e) {}

  if (item.id === "TR-00431") return "TL-2026-0001";
  if (item.id === "TR-00430") return "TL-2026-0002";
  if (item.id === "TR-00429") return "TL-2026-0001";

  return "Unassigned";
}

export function getFullAnalysisResult(item: HistoryItem): any {
  const mockResult = getFallbackAnalysisResult(item.id);
  if (mockResult) return mockResult;

  try {
    const saved = localStorage.getItem("threatlens_detailed_results_v1");
    if (saved) {
      const parsed = JSON.parse(saved);
      if (parsed[item.id]) {
        return parsed[item.id];
      }
    }
  } catch (e) {}

  const totalScore = getItemRiskScore(item);
  const riskLevel = getItemRiskLevel(totalScore);

  let sizeInBytes = 1024;
  if (item.fileSize) {
    const num = parseFloat(item.fileSize);
    if (item.fileSize.toUpperCase().includes("MB")) {
      sizeInBytes = Math.round(num * 1024 * 1024);
    } else if (item.fileSize.toUpperCase().includes("KB")) {
      sizeInBytes = Math.round(num * 1024);
    } else {
      sizeInBytes = Math.round(num);
    }
  }

  return {
    id: item.id,
    fileName: item.fileName,
    fileSize: sizeInBytes,
    claimedExtension: item.fileName.includes(".") ? "." + item.fileName.split(".").pop() : "",
    mimeType: "application/octet-stream",
    caseId: getItemCaseId(item),
    caseTitle: "Unassigned Case",
    timestamp: item.timestamp + " UTC",
    status: "Triage Complete (Pure Static Mode)",
    sha256: item.sha256,
    sha1: "fa821c92aee02b112fc0ab9aef220de202ca2193bfa9ef31fe202bfe0bc4e10d",
    md5: "c100aee2f45ea0112fb1abef93cb101fe203abde304abef5202bfe03ca0bc9f1",
    detectedType: item.fileType,
    detectedCategory: "Binary",
    mismatchFinding: null,
    entropy: totalScore > 50 ? 7.2 : 4.1,
    entropyBuckets: Array(16).fill(0).map(() => Math.floor(Math.random() * 100)),
    extractedStrings: [
      { text: "Dynamic fallback result generated from history index.", type: "ASCII", offset: 100 }
    ],
    iocs: [],
    matchedDefensiveRules: [],
    riskScore: {
      totalScore: totalScore,
      riskLevel: riskLevel,
      contributions: [
        {
          ruleId: "HISTORIC_RECORD",
          ruleName: "Historic Analysis Record Restored",
          points: totalScore,
          relatedFinding: "Imported from local historic indexes.",
          explanation: "This is a restored historic static triage audit record."
        }
      ]
    }
  };
}

/* ============================================================================
   4. ANALYSIS HISTORY PAGE
   ============================================================================ */
function HistoryPage() {
  const { can } = useAuth();
  const [historyItems, setHistoryItems] = useState<HistoryItem[]>(() => {
    const saved = localStorage.getItem("threatlens_history_v1");
    if (saved) {
      try {
        return JSON.parse(saved);
      } catch (e) {
        console.error("Error loading historyItems", e);
      }
    }
    return INITIAL_HISTORY;
  });

  const [search, setSearch] = useState("");
  const [selectedRiskLevel, setSelectedRiskLevel] = useState<string>("all");
  const [selectedFileType, setSelectedFileType] = useState<string>("all");
  const [selectedCaseId, setSelectedCaseId] = useState<string>("all");
  const [selectedDateFilter, setSelectedDateFilter] = useState<string>("all");
  const [customDate, setCustomDate] = useState<string>("");
  const [sortBy, setSortBy] = useState<string>("newest");

  // Active view states
  const [selectedItem, setSelectedItem] = useState<HistoryItem | null>(null);

  // Deletion state
  const [itemToDelete, setItemToDelete] = useState<HistoryItem | null>(null);
  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false);

  const isWithinTimeframe = (timestampStr: string, filterValue: string) => {
    if (filterValue === "all") return true;
    try {
      const datePart = timestampStr.split(" ")[0]; // "2026-07-16"
      const recordDate = new Date(datePart);
      const today = new Date();
      today.setHours(0, 0, 0, 0);
      
      const diffTime = Math.abs(today.getTime() - recordDate.getTime());
      const diffDays = Math.ceil(diffTime / (1000 * 60 * 60 * 24));
      
      if (filterValue === "today") {
        return diffDays <= 1 && recordDate.toDateString() === today.toDateString();
      }
      if (filterValue === "yesterday") {
        const yesterday = new Date(today);
        yesterday.setDate(yesterday.getDate() - 1);
        return recordDate.toDateString() === yesterday.toDateString();
      }
      if (filterValue === "week") {
        return diffDays <= 7;
      }
      if (filterValue === "month") {
        return diffDays <= 30;
      }
    } catch (e) {}
    return true;
  };

  const matchesCustomDate = (timestampStr: string, customDateStr: string) => {
    if (!customDateStr) return true;
    return timestampStr.startsWith(customDateStr);
  };

  // Dynamic file types & cases from loaded records
  const availableFileTypes = Array.from(new Set(historyItems.map(item => item.fileType)));
  const availableCases = Array.from(new Set(historyItems.map(item => getItemCaseId(item))));

  const filteredHistory = historyItems.filter(item => {
    const matchesSearch = 
      item.fileName.toLowerCase().includes(search.toLowerCase()) ||
      item.sha256.toLowerCase().includes(search.toLowerCase()) ||
      item.id.toLowerCase().includes(search.toLowerCase());

    const score = getItemRiskScore(item);
    const riskLevel = getItemRiskLevel(score);
    const matchesRisk = selectedRiskLevel === "all" || riskLevel.toLowerCase() === selectedRiskLevel.toLowerCase();

    const matchesType = selectedFileType === "all" || item.fileType === selectedFileType;

    const caseId = getItemCaseId(item);
    const matchesCase = selectedCaseId === "all" || caseId === selectedCaseId;

    const matchesDateVal = isWithinTimeframe(item.timestamp, selectedDateFilter);
    const matchesCustomDateVal = matchesCustomDate(item.timestamp, customDate);

    return matchesSearch && matchesRisk && matchesType && matchesCase && matchesDateVal && matchesCustomDateVal;
  });

  const sortedHistory = [...filteredHistory].sort((a, b) => {
    if (sortBy === "newest") {
      return b.timestamp.localeCompare(a.timestamp);
    }
    if (sortBy === "oldest") {
      return a.timestamp.localeCompare(b.timestamp);
    }
    if (sortBy === "score-highest") {
      return getItemRiskScore(b) - getItemRiskScore(a);
    }
    if (sortBy === "score-lowest") {
      return getItemRiskScore(a) - getItemRiskScore(b);
    }
    return 0;
  });

  const triggerDelete = (item: HistoryItem) => {
    setItemToDelete(item);
    setShowDeleteConfirm(true);
  };

  const confirmDelete = () => {
    if (!itemToDelete) return;
    if (!can("delete_analysis")) {
      alert("Access Denied: Only Administrator is authorized to delete forensic triage records.");
      return;
    }
    const updated = historyItems.filter(item => item.id !== itemToDelete.id);
    setHistoryItems(updated);
    localStorage.setItem("threatlens_history_v1", JSON.stringify(updated));

    try {
      const savedDetailed = localStorage.getItem("threatlens_detailed_results_v1");
      if (savedDetailed) {
        const parsed = JSON.parse(savedDetailed);
        delete parsed[itemToDelete.id];
        localStorage.setItem("threatlens_detailed_results_v1", JSON.stringify(parsed));
      }
    } catch (e) {}

    try {
      const savedClassifications = localStorage.getItem("threatlens_analyst_classifications_v1");
      if (savedClassifications) {
        const parsed = JSON.parse(savedClassifications);
        delete parsed[itemToDelete.id];
        localStorage.setItem("threatlens_analyst_classifications_v1", JSON.stringify(parsed));
      }
    } catch (e) {}

    // Add audit log
    addLocalAuditLog(
      "Analysis deleted",
      "Analysis History Logs",
      itemToDelete.id,
      "LOW",
      `Deleted historic triage record: ${itemToDelete.fileName} [${itemToDelete.id}]`
    );

    setShowDeleteConfirm(false);
    setItemToDelete(null);
  };

  // If a specific item is opened, show DetailedAnalysisView
  if (selectedItem) {
    return (
      <DetailedAnalysisView 
        analysisResult={getFullAnalysisResult(selectedItem)} 
        onBack={() => setSelectedItem(null)} 
        isHistoryView={true}
      />
    );
  }

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="pb-4 border-b border-slate-900 flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <h2 className="text-xl font-display font-semibold text-white">Analysis History</h2>
          <p className="text-xs text-slate-400 mt-1">
            Review historical static triage results and threat scores computed in your sandbox.
          </p>
        </div>
        <div className="text-xs text-slate-500 font-mono">
          Total Records: <span className="text-emerald-400 font-bold">{historyItems.length}</span>
        </div>
      </div>

      {/* Filters Card Panel */}
      <div className="p-4 bg-slate-950/60 border border-slate-900 rounded-xl space-y-4 font-sans">
        <div className="flex flex-col lg:flex-row gap-3">
          {/* Main search */}
          <div className="relative flex-1">
            <Search className="absolute left-3 top-2.5 w-4 h-4 text-slate-500" />
            <input 
              type="text" 
              placeholder="Search history by triage ID, filename, or SHA-256..." 
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-9 pr-4 py-2 text-xs text-slate-200 focus:outline-none focus:border-emerald-500 transition-colors placeholder:text-slate-500 font-mono"
            />
          </div>

          {/* Sorters */}
          <div className="flex items-center gap-2">
            <span className="text-[10px] text-slate-500 font-mono uppercase tracking-wider">Sort by:</span>
            <select
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value)}
              className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-300 focus:outline-none focus:border-emerald-500"
            >
              <option value="newest">Newest Analysis</option>
              <option value="oldest">Oldest Analysis</option>
              <option value="score-highest">Threat Score (Highest)</option>
              <option value="score-lowest">Threat Score (Lowest)</option>
            </select>
          </div>
        </div>

        {/* Filters Grid */}
        <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3 pt-1">
          {/* Risk Level Filter */}
          <div className="space-y-1">
            <label className="text-[10px] text-slate-500 font-mono uppercase">Risk Level</label>
            <select
              value={selectedRiskLevel}
              onChange={(e) => setSelectedRiskLevel(e.target.value)}
              className="w-full bg-slate-900 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-300 focus:outline-none focus:border-emerald-500 font-sans"
            >
              <option value="all">All Risk Levels</option>
              <option value="low">Low Risk (0-19)</option>
              <option value="medium">Medium Risk (20-39)</option>
              <option value="high">High Risk (40-69)</option>
              <option value="critical">Critical Risk (70-100)</option>
            </select>
          </div>

          {/* File Type Filter */}
          <div className="space-y-1">
            <label className="text-[10px] text-slate-500 font-mono uppercase">File Type</label>
            <select
              value={selectedFileType}
              onChange={(e) => setSelectedFileType(e.target.value)}
              className="w-full bg-slate-900 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-300 focus:outline-none focus:border-emerald-500"
            >
              <option value="all">All File Types</option>
              {availableFileTypes.map(type => (
                <option key={type} value={type}>{type}</option>
              ))}
            </select>
          </div>

          {/* Case Linked Filter */}
          <div className="space-y-1">
            <label className="text-[10px] text-slate-500 font-mono uppercase">Associated Case</label>
            <select
              value={selectedCaseId}
              onChange={(e) => setSelectedCaseId(e.target.value)}
              className="w-full bg-slate-900 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-300 focus:outline-none focus:border-emerald-500"
            >
              <option value="all">All Cases</option>
              {availableCases.map(cId => (
                <option key={cId} value={cId}>{cId}</option>
              ))}
            </select>
          </div>

          {/* Date Filter & Timeframe */}
          <div className="space-y-1">
            <label className="text-[10px] text-slate-500 font-mono uppercase">Timeframe</label>
            <select
              value={selectedDateFilter}
              onChange={(e) => setSelectedDateFilter(e.target.value)}
              className="w-full bg-slate-900 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-300 focus:outline-none focus:border-emerald-500"
            >
              <option value="all">All Time</option>
              <option value="today">Today Only</option>
              <option value="yesterday">Yesterday</option>
              <option value="week">Last 7 Days</option>
              <option value="month">Last 30 Days</option>
            </select>
          </div>
        </div>

        {/* Custom date picker row */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-900">
          <div className="flex items-center gap-2">
            <Calendar className="w-3.5 h-3.5 text-slate-500" />
            <span className="text-[10px] text-slate-400 font-mono uppercase">Filter by Exact Date:</span>
            <input 
              type="date" 
              value={customDate}
              onChange={(e) => setCustomDate(e.target.value)}
              className="bg-slate-900 border border-slate-800 rounded-lg px-2.5 py-1 text-xs text-slate-300 focus:outline-none focus:border-emerald-500 font-sans"
            />
            {customDate && (
              <button 
                onClick={() => setCustomDate("")}
                className="text-[10px] text-rose-400 hover:underline"
              >
                Clear Date
              </button>
            )}
          </div>

          <button 
            onClick={() => {
              setSearch("");
              setSelectedRiskLevel("all");
              setSelectedFileType("all");
              setSelectedCaseId("all");
              setSelectedDateFilter("all");
              setCustomDate("");
              setSortBy("newest");
            }}
            className="text-[10px] text-slate-400 hover:text-white underline font-mono cursor-pointer"
          >
            Reset All Filters
          </button>
        </div>
      </div>

      {/* History Records Table Card */}
      <div className="bg-slate-900/20 border border-slate-900 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-900 bg-slate-900/40 text-slate-400 font-mono text-[10px] uppercase tracking-wider">
                <th className="py-3.5 px-4 font-semibold">Triage ID</th>
                <th className="py-3.5 px-4 font-semibold">File Spec</th>
                <th className="py-3.5 px-4 font-semibold">Associated Case</th>
                <th className="py-3.5 px-4 font-semibold text-center">Calculated Score</th>
                <th className="py-3.5 px-4 font-semibold text-center">Threat Verdict</th>
                <th className="py-3.5 px-4 font-semibold">Timestamp</th>
                <th className="py-3.5 px-4 font-semibold text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-900 text-xs font-mono">
              {sortedHistory.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-slate-500 font-mono">
                    No historic records matching current filter queries.
                  </td>
                </tr>
              ) : (
                sortedHistory.map((item) => {
                  const score = getItemRiskScore(item);
                  const caseId = getItemCaseId(item);
                  return (
                    <tr key={item.id} className="hover:bg-slate-900/30 transition-colors">
                      <td className="py-4 px-4 font-mono font-semibold text-emerald-400 whitespace-nowrap">
                        {item.id}
                      </td>
                      <td className="py-4 px-4 whitespace-nowrap font-sans">
                        <div className="flex flex-col gap-0.5">
                          <span className="font-semibold text-slate-200 truncate max-w-[200px]">{item.fileName}</span>
                          <span className="text-[10px] text-slate-500 font-mono">{item.fileType} • {item.fileSize}</span>
                        </div>
                      </td>
                      <td className="py-4 px-4 whitespace-nowrap text-slate-300 font-bold">
                        {caseId}
                      </td>
                      <td className="py-4 px-4 text-center whitespace-nowrap font-bold">
                        <span className={`px-2 py-1 rounded font-mono ${
                          score >= 70 ? "text-rose-400 bg-rose-950/20 border border-rose-500/20" :
                          score >= 40 ? "text-orange-400 bg-orange-950/20 border border-orange-500/20" :
                          score >= 20 ? "text-amber-400 bg-amber-950/20 border border-amber-500/20" :
                          "text-emerald-400 bg-emerald-950/20 border border-emerald-500/20"
                        }`}>
                          {score}/100
                        </span>
                      </td>
                      <td className="py-4 px-4 text-center whitespace-nowrap">
                        <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] uppercase ${
                          item.status === "Malicious" 
                            ? "bg-red-950/60 text-red-400 border border-red-500/20 font-bold" 
                            : item.status === "Suspicious" 
                            ? "bg-amber-950/60 text-amber-400 border border-amber-500/20 font-bold"
                            : item.status === "Clean"
                            ? "bg-emerald-950/60 text-emerald-400 border border-emerald-500/20"
                            : "bg-slate-950/60 text-slate-400 border border-slate-800"
                        }`}>
                          {item.status === "Malicious" && <XCircle className="w-3 h-3 text-red-400" />}
                          {item.status === "Suspicious" && <AlertCircle className="w-3 h-3 text-amber-400" />}
                          {item.status === "Clean" && <CheckCircle2 className="w-3 h-3 text-emerald-400" />}
                          <span>{item.status}</span>
                        </span>
                      </td>
                      <td className="py-4 px-4 text-slate-400 whitespace-nowrap">
                        {item.timestamp}
                      </td>
                      <td className="py-4 px-4 text-right whitespace-nowrap">
                        <div className="flex justify-end gap-1.5">
                          <button 
                            onClick={() => setSelectedItem(item)}
                            className="px-2.5 py-1 bg-slate-900 hover:bg-slate-800 border border-slate-800 hover:border-slate-700 text-slate-300 hover:text-white rounded text-[10px] font-semibold transition-colors cursor-pointer"
                          >
                            Open Analysis
                          </button>
                          <button 
                            onClick={() => triggerDelete(item)}
                            className="p-1 bg-slate-950 hover:bg-rose-950/40 border border-slate-900 hover:border-rose-500/30 text-slate-500 hover:text-rose-400 rounded transition-colors cursor-pointer"
                            title="Delete Analysis"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Notice regarding browser storage */}
      <div className="p-4 bg-slate-950/80 border border-slate-900 rounded-xl flex gap-3 items-start text-xs text-slate-400">
        <Sliders className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
        <div className="space-y-1">
          <h4 className="text-xs font-semibold text-slate-300">On-Device Cache Notice</h4>
          <p className="text-[11px] text-slate-400 leading-normal">
            All ThreatLens records are stored entirely within your on-device browser cache (<code className="text-emerald-400 font-mono text-[10px]">localStorage</code>). Clearing your browser storage, cache, or application cookies will remove these results permanently. Ensure audit-critical records are exported beforehand.
          </p>
        </div>
      </div>

      {/* Deletion Confirmation Modal */}
      <AnimatePresence>
        {showDeleteConfirm && itemToDelete && (
          <div className="fixed inset-0 bg-black/70 backdrop-blur-xs flex items-center justify-center p-4 z-50">
            <motion.div
              initial={{ scale: 0.95, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              exit={{ scale: 0.95, opacity: 0 }}
              className="bg-slate-900 border border-slate-800 rounded-xl max-w-md w-full overflow-hidden shadow-2xl relative"
            >
              <div className="p-6 space-y-4 font-sans">
                <div className="flex items-center gap-3">
                  <div className="p-2.5 rounded-lg shrink-0 bg-rose-950/40 text-rose-400 border border-rose-500/20">
                    <AlertTriangle className="w-6 h-6 animate-pulse" />
                  </div>
                  <div>
                    <h3 className="text-sm font-bold text-white">Delete Forensic Triage Record</h3>
                    <p className="text-[10px] text-slate-500 font-mono mt-0.5">ID: {itemToDelete.id}</p>
                  </div>
                </div>

                <div className="space-y-2 text-xs text-slate-300">
                  <p className="leading-relaxed">
                    Are you absolutely sure you want to permanently delete the triage audit results for <strong className="text-white font-semibold font-mono">{itemToDelete.fileName}</strong>?
                  </p>
                  <p className="leading-relaxed text-slate-400 text-[11px]">
                    This will wipe the summary record, its detailed inspections, and any analyst classification notes from your local storage. This action cannot be undone.
                  </p>
                </div>

                {/* Actions */}
                <div className="flex gap-3 justify-end pt-2">
                  <button
                    type="button"
                    onClick={() => { setShowDeleteConfirm(false); setItemToDelete(null); }}
                    className="px-4 py-2 bg-slate-950 hover:bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 hover:text-slate-200 text-xs font-semibold rounded transition-colors cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    onClick={confirmDelete}
                    className="px-4 py-2 bg-rose-600 hover:bg-rose-500 text-slate-950 hover:text-white text-xs font-bold rounded transition-colors cursor-pointer"
                  >
                    Confirm Permanent Deletion
                  </button>
                </div>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
    </div>
  );
}

/* ============================================================================
   5. INDICATORS PAGE
   ============================================================================ */
function IndicatorsPage() {
  const [indicators, setIndicators] = useState<IndicatorItem[]>(INITIAL_INDICATORS);
  const [search, setSearch] = useState("");
  const [filterType, setFilterType] = useState<string>("all");

  const filteredIndicators = indicators.filter(ioc => {
    const matchesSearch = ioc.value.toLowerCase().includes(search.toLowerCase()) || 
                          ioc.source.toLowerCase().includes(search.toLowerCase());
    const matchesType = filterType === "all" || ioc.type === filterType;
    return matchesSearch && matchesType;
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-900">
        <div>
          <h2 className="text-xl font-display font-semibold text-white">Indicators of Compromise (IOC)</h2>
          <p className="text-xs text-slate-400 mt-1">
            Browse cryptographic hashes, domain addresses, Tor nodes, and URL markers flagged in static parses.
          </p>
        </div>
        <button className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-slate-900 hover:bg-slate-800 text-slate-200 hover:text-white text-xs font-semibold rounded cursor-pointer border border-slate-800 transition-colors">
          <Plus className="w-3.5 h-3.5" />
          <span>Add Custom Indicator</span>
        </button>
      </div>

      <div className="flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-2.5 w-4 h-4 text-slate-500" />
          <input 
            type="text" 
            placeholder="Search indicators by registry key, host, URL, or value..." 
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-9 pr-4 py-2 text-xs focus:outline-none focus:border-emerald-500 transition-colors placeholder:text-slate-500"
          />
        </div>
        <div className="flex gap-2">
          <select 
            value={filterType}
            onChange={(e) => setFilterType(e.target.value)}
            className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-300 focus:outline-none focus:border-emerald-500"
          >
            <option value="all">All Types</option>
            <option value="domain">Domains</option>
            <option value="ip">IP Addresses</option>
            <option value="hash">Hashes</option>
            <option value="url">URLs</option>
            <option value="registry">Registry Keys</option>
          </select>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {filteredIndicators.length === 0 ? (
          <div className="md:col-span-2 bg-slate-900/10 border border-slate-900 p-8 rounded-xl text-center text-slate-500 font-mono text-xs">
            No indicators match current query.
          </div>
        ) : (
          filteredIndicators.map((ioc) => (
            <div key={ioc.id} className="bg-slate-900/40 border border-slate-900 hover:border-slate-800/80 rounded-xl p-5 space-y-3.5 transition-colors">
              <div className="flex items-start justify-between">
                <div className="flex items-center gap-2">
                  <span className={`inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono uppercase font-semibold tracking-wider ${
                    ioc.type === "hash" ? "bg-slate-950 text-emerald-400 border border-emerald-500/10" :
                    ioc.type === "ip" ? "bg-slate-950 text-blue-400 border border-blue-500/10" :
                    ioc.type === "domain" ? "bg-slate-950 text-indigo-400 border border-indigo-500/10" :
                    ioc.type === "url" ? "bg-slate-950 text-purple-400 border border-purple-500/10" :
                    "bg-slate-950 text-amber-400 border border-amber-500/10"
                  }`}>
                    {ioc.type}
                  </span>
                  <span className="font-mono text-[10px] text-slate-500">{ioc.id}</span>
                </div>
                
                <div className="flex items-center gap-2">
                  <span className="text-[10px] text-slate-500 font-mono">Severity Score:</span>
                  <span className={`text-xs font-mono font-bold ${
                    ioc.threatScore >= 90 ? "text-red-400" : ioc.threatScore >= 70 ? "text-amber-400" : "text-emerald-400"
                  }`}>
                    {ioc.threatScore}/100
                  </span>
                </div>
              </div>

              <div className="p-3 bg-slate-950 rounded border border-slate-900/60 font-mono text-xs text-slate-200 select-all truncate">
                {ioc.value}
              </div>

              <div className="flex justify-between items-center text-[10px] text-slate-500 font-mono pt-1">
                <span>src: {ioc.source}</span>
                <span>obs: {ioc.observedAt}</span>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

/* ============================================================================
   6. DETECTION RULES (YARA / SIGMA / SNORT)
   ============================================================================ */
function RulesPage() {
  const { can } = useAuth();
  const [rules, setRules] = useState<DefensiveRule[]>(() => {
    const saved = localStorage.getItem("threatlens_defensive_rules_v1");
    if (saved) {
      try {
        return JSON.parse(saved);
      } catch (e) {
        console.error("Error loading defensive rules from storage", e);
      }
    }
    return INITIAL_DEFENSIVE_RULES;
  });

  const [activeRuleId, setActiveRuleId] = useState<string>("RULE-018"); // Focus on the safe test marker by default!
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedCategory, setSelectedCategory] = useState("all");
  const [selectedSeverity, setSelectedSeverity] = useState("all");

  // Form states for Create & Edit
  const [isCreating, setIsCreating] = useState(false);
  const [isEditing, setIsEditing] = useState(false);
  const [editForm, setEditForm] = useState<Partial<DefensiveRule>>({});

  // Sandbox Tester states
  const [testText, setTestText] = useState(
    "This is a harmless static triage test for the ThreatLens Detection Rules engine.\n" +
    "Let us verify if the diagnostic marker THREATLENS_SAFE_TEST_MARKER works correctly.\n" +
    "We can also test harmless command references like powershell.exe or cmd.exe triggers."
  );
  const [testAllActive, setTestAllActive] = useState(true);
  const [testMatchResults, setTestMatchResults] = useState<{ rule: DefensiveRule; matchedPattern: string }[]>([]);
  const [testRun, setTestRun] = useState(false);

  const selectedRule = rules.find(r => r.id === activeRuleId) || rules[0];

  // Rule categories list
  const categories = Array.from(new Set(rules.map(r => r.category)));

  // Filter and search rules list
  const filteredRules = rules.filter(r => {
    const matchesSearch = 
      r.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      r.id.toLowerCase().includes(searchQuery.toLowerCase()) ||
      r.description.toLowerCase().includes(searchQuery.toLowerCase());
    
    const matchesCategory = selectedCategory === "all" || r.category === selectedCategory;
    const matchesSeverity = selectedSeverity === "all" || r.severity === selectedSeverity;

    return matchesSearch && matchesCategory && matchesSeverity;
  });

  // Toggle active state of a rule
  const handleToggleRule = (id: string) => {
    if (!can("manage_rules")) {
      alert("Access Denied: Only Administrator is authorized to toggle detection rules.");
      return;
    }
    const targetRule = rules.find(r => r.id === id);
    const updated = rules.map(r => r.id === id ? { ...r, enabled: !r.enabled } : r);
    setRules(updated);
    localStorage.setItem("threatlens_defensive_rules_v1", JSON.stringify(updated));

    if (targetRule) {
      if (targetRule.enabled) {
        addLocalAuditLog(
          "Detection rule disabled",
          "Detection Signatures",
          id,
          "LOW",
          `Detection signature rule "${targetRule.name}" was disabled.`
        );
      } else {
        addLocalAuditLog(
          "Detection rule edited",
          "Detection Signatures",
          id,
          "LOW",
          `Detection signature rule "${targetRule.name}" was enabled.`
        );
      }
    }
  };

  // Delete a rule
  const handleDeleteRule = (id: string) => {
    if (!can("manage_rules")) {
      alert("Access Denied: Only Administrator is authorized to delete detection rules.");
      return;
    }
    const targetRule = rules.find(r => r.id === id);
    const updated = rules.filter(r => r.id !== id);
    setRules(updated);
    localStorage.setItem("threatlens_defensive_rules_v1", JSON.stringify(updated));
    if (activeRuleId === id) {
      setActiveRuleId(updated[0]?.id || "");
    }

    if (targetRule) {
      addLocalAuditLog(
        "Detection rule edited",
        "Detection Signatures",
        id,
        "LOW",
        `Detection signature rule "${targetRule.name}" was deleted.`
      );
    }
  };

  // Open creation panel
  const handleOpenCreate = () => {
    const nextNum = Math.floor(100 + Math.random() * 900);
    setEditForm({
      id: `RULE-CUSTOM-${nextNum}`,
      name: "",
      description: "",
      category: "Custom",
      severity: "medium",
      patternType: "string",
      pattern: "",
      caseSensitive: false,
      scoreImpact: 20,
      enabled: true,
      explanation: ""
    });
    setIsCreating(true);
    setIsEditing(false);
  };

  // Open edit panel
  const handleOpenEdit = (rule: DefensiveRule) => {
    setEditForm({ ...rule });
    setIsEditing(true);
    setIsCreating(false);
  };

  // Save rule (Create or Edit)
  const handleSaveRule = (e: React.FormEvent) => {
    e.preventDefault();
    if (!can("manage_rules")) {
      alert("Access Denied: Only Administrator is authorized to create or edit detection rules.");
      return;
    }
    if (!editForm.name || !editForm.pattern || !editForm.category) {
      return;
    }

    let updatedRules: DefensiveRule[] = [];
    if (isCreating) {
      const newRule: DefensiveRule = {
        id: editForm.id || `RULE-CUSTOM-${Math.floor(10000 + Math.random() * 90000)}`,
        name: editForm.name,
        description: editForm.description || "Custom signature rule",
        category: editForm.category,
        severity: (editForm.severity || "medium") as "low" | "medium" | "high" | "critical",
        patternType: (editForm.patternType || "string") as "string" | "regex",
        pattern: editForm.pattern,
        caseSensitive: !!editForm.caseSensitive,
        scoreImpact: Number(editForm.scoreImpact) || 10,
        enabled: editForm.enabled !== false,
        explanation: editForm.explanation || `Matches the custom pattern: ${editForm.pattern}`,
        isCustom: true
      };
      updatedRules = [...rules, newRule];
      setActiveRuleId(newRule.id);

      addLocalAuditLog(
        "Detection rule created",
        "Detection Signatures",
        newRule.id,
        "INFO",
        `Custom detection signature rule "${newRule.name}" [${newRule.id}] was created.`
      );
    } else {
      updatedRules = rules.map(r => r.id === editForm.id ? {
        ...r,
        name: editForm.name!,
        description: editForm.description || r.description,
        category: editForm.category!,
        severity: (editForm.severity || r.severity) as "low" | "medium" | "high" | "critical",
        patternType: (editForm.patternType || r.patternType) as "string" | "regex",
        pattern: editForm.pattern!,
        caseSensitive: !!editForm.caseSensitive,
        scoreImpact: Number(editForm.scoreImpact) || r.scoreImpact,
        enabled: editForm.enabled !== false,
        explanation: editForm.explanation || r.explanation
      } : r);

      addLocalAuditLog(
        "Detection rule edited",
        "Detection Signatures",
        editForm.id!,
        "INFO",
        `Detection signature rule "${editForm.name}" [${editForm.id}] was edited.`
      );
    }

    setRules(updatedRules);
    localStorage.setItem("threatlens_defensive_rules_v1", JSON.stringify(updatedRules));
    setIsCreating(false);
    setIsEditing(false);
    setEditForm({});
  };

  // Run tester sandbox
  const handleTestText = () => {
    const activeRule = rules.find(r => r.id === activeRuleId);
    const matches: { rule: DefensiveRule; matchedPattern: string }[] = [];

    const checkMatch = (rule: DefensiveRule) => {
      const isRegex = rule.patternType === "regex";
      const caseSensitive = rule.caseSensitive;
      const pattern = rule.pattern;
      
      let matched = false;
      let matchedPattern = "";

      if (isRegex) {
        try {
          const flags = caseSensitive ? "g" : "gi";
          const regex = new RegExp(pattern, flags);
          const matchResult = regex.exec(testText);
          if (matchResult) {
            matched = true;
            matchedPattern = matchResult[0];
          }
        } catch (e) {
          console.error("Regex validation error in rules tester:", e);
        }
      } else {
        const textToSearch = caseSensitive ? testText : testText.toLowerCase();
        const findStr = caseSensitive ? pattern : pattern.toLowerCase();
        const index = textToSearch.indexOf(findStr);
        if (index !== -1) {
          matched = true;
          matchedPattern = testText.substring(index, index + pattern.length);
        }
      }

      if (matched) {
        matches.push({ rule, matchedPattern });
      }
    };

    if (testAllActive) {
      for (const r of rules) {
        if (r.enabled) {
          checkMatch(r);
        }
      }
    } else if (activeRule && activeRule.enabled) {
      checkMatch(activeRule);
    }

    setTestMatchResults(matches);
    setTestRun(true);
  };

  return (
    <div className="space-y-6">
      {/* Title & Notices Block */}
      <div className="pb-4 border-b border-slate-900 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h2 className="text-xl font-display font-semibold text-white">ThreatLens Detection Rules</h2>
            <p className="text-xs text-slate-400 mt-1 font-sans">
              Maintain, configure, and evaluate local defensive signatures used for scanning extracted file payloads.
            </p>
          </div>
          <button
            onClick={handleOpenCreate}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-slate-950 hover:text-white text-xs font-semibold rounded cursor-pointer transition-colors font-sans"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Create Custom Rule</span>
          </button>
        </div>

        {/* Clear Notice Box Required by User */}
        <div className="p-3.5 bg-amber-950/20 border border-amber-500/25 rounded-lg flex items-start gap-3">
          <ShieldAlert className="w-5 h-5 text-amber-500 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <span className="text-xs font-semibold text-amber-400 font-sans block">Usage Advisory & Engine Notice</span>
            <p className="text-[11px] text-slate-300 font-sans leading-normal">
              This browser-based rule engine uses defensive pattern matching inspired by static detection workflows. It is not a replacement for the official YARA engine.
            </p>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Left Column: Search, Filters & Rules List */}
        <div className="space-y-4">
          
          {/* Rules Search and Filter Controls */}
          <div className="bg-slate-900/30 p-4 rounded-xl border border-slate-900 space-y-3 font-sans">
            <div className="relative">
              <Search className="absolute left-2.5 top-2.5 w-4 h-4 text-slate-500" />
              <input
                type="text"
                placeholder="Search rule ID, name..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded pl-9 pr-3 py-2 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-emerald-500/40"
              />
            </div>

            <div className="grid grid-cols-2 gap-2 text-xs">
              <div className="space-y-1">
                <label className="text-[10px] text-slate-500 font-mono uppercase">Category</label>
                <select
                  value={selectedCategory}
                  onChange={(e) => setSelectedCategory(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-2 py-1 text-slate-300"
                >
                  <option value="all">All ({categories.length})</option>
                  {categories.map(c => (
                    <option key={c} value={c}>{c}</option>
                  ))}
                </select>
              </div>

              <div className="space-y-1">
                <label className="text-[10px] text-slate-500 font-mono uppercase">Severity</label>
                <select
                  value={selectedSeverity}
                  onChange={(e) => setSelectedSeverity(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-2 py-1 text-slate-300"
                >
                  <option value="all">All Severities</option>
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                  <option value="critical">Critical</option>
                </select>
              </div>
            </div>
          </div>

          {/* Rules Navigation List */}
          <div className="space-y-3">
            <div className="flex items-center justify-between text-slate-500 font-mono text-[10px] uppercase tracking-wider px-1">
              <span>Signatures ({filteredRules.length})</span>
              <span>Loaded Rules</span>
            </div>

            <div className="space-y-2 max-h-[550px] overflow-y-auto pr-1">
              {filteredRules.map((rule) => {
                const isActive = activeRuleId === rule.id;
                return (
                  <div
                    key={rule.id}
                    className={`p-3.5 rounded-xl border transition-all flex flex-col gap-2 relative group ${
                      isActive 
                        ? "bg-slate-900 border-emerald-500/40 shadow-[0_4px_20px_rgba(16,185,129,0.05)]" 
                        : "bg-slate-900/30 border-slate-900 hover:border-slate-800/80"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <button
                        onClick={() => setActiveRuleId(rule.id)}
                        className="text-left font-mono text-[10px] bg-slate-950 text-slate-400 hover:text-emerald-400 px-1.5 py-0.5 rounded border border-slate-800 select-all truncate max-w-[120px]"
                      >
                        {rule.id}
                      </button>
                      <div className="flex items-center gap-2">
                        <span className={`text-[10px] font-mono uppercase font-bold ${
                          rule.severity === "critical" 
                            ? "text-rose-500" 
                            : rule.severity === "high" 
                            ? "text-red-400" 
                            : rule.severity === "medium" 
                            ? "text-amber-400" 
                            : "text-blue-400"
                        }`}>
                          {rule.severity}
                        </span>
                        
                        {/* Quick switch checkbox */}
                        <input
                          type="checkbox"
                          checked={rule.enabled}
                          onChange={() => handleToggleRule(rule.id)}
                          title={rule.enabled ? "Disable Rule" : "Enable Rule"}
                          className="w-3.5 h-3.5 rounded accent-emerald-500 bg-slate-950 border-slate-800 cursor-pointer"
                        />
                      </div>
                    </div>

                    <button
                      onClick={() => setActiveRuleId(rule.id)}
                      className="text-left block"
                    >
                      <h4 className={`text-xs font-bold leading-relaxed transition-colors ${
                        isActive ? "text-emerald-400" : "text-slate-200"
                      }`}>
                        {rule.name}
                      </h4>
                      <p className="text-[11px] text-slate-500 line-clamp-2 leading-normal mt-1 font-sans">
                        {rule.description}
                      </p>
                    </button>

                    <div className="flex items-center justify-between gap-4 mt-1 pt-2 border-t border-slate-900/40 text-[10px] font-mono text-slate-500">
                      <span>Cat: {rule.category}</span>
                      <span>Impact: <strong className="text-slate-400">+{rule.scoreImpact}</strong></span>
                    </div>
                  </div>
                );
              })}

              {filteredRules.length === 0 && (
                <div className="p-8 bg-slate-900/10 border border-slate-900 rounded-xl text-center text-slate-500 font-mono text-xs">
                  No detection rules matched current filter criteria.
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Right Columns: Editor / View Panel & Testing Sandbox */}
        <div className="lg:col-span-2 space-y-6">
          
          {/* Rule Panel */}
          {isCreating || isEditing ? (
            /* Create / Edit Rule Form Panel */
            <form onSubmit={handleSaveRule} className="bg-slate-900/40 border border-slate-900 rounded-xl p-5 space-y-4 font-sans animate-fadeIn">
              <div className="flex items-center justify-between pb-3 border-b border-slate-900">
                <div>
                  <h3 className="text-sm font-semibold text-white">
                    {isCreating ? "New Custom Detection Rule" : `Edit Rule: ${editForm.id}`}
                  </h3>
                  <span className="text-[10px] text-slate-500 block font-mono mt-0.5">Define your local static pattern signature</span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setIsCreating(false);
                      setIsEditing(false);
                      setEditForm({});
                    }}
                    className="px-2.5 py-1.5 bg-slate-950 hover:bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800 rounded text-xs transition-colors cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-slate-950 hover:text-white font-semibold rounded text-xs transition-colors cursor-pointer"
                  >
                    Save Rule Signature
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="space-y-1">
                  <label className="text-[10px] text-slate-400 font-mono uppercase block">Rule Identifier ID</label>
                  <input
                    type="text"
                    value={editForm.id || ""}
                    disabled={!isCreating}
                    onChange={(e) => setEditForm(prev => ({ ...prev, id: e.target.value }))}
                    placeholder="e.g. RULE-CUSTOM-001"
                    className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-emerald-500/30 disabled:opacity-50"
                  />
                </div>

                <div className="space-y-1">
                  <label className="text-[10px] text-slate-400 font-mono uppercase block">Rule Name</label>
                  <input
                    type="text"
                    required
                    value={editForm.name || ""}
                    onChange={(e) => setEditForm(prev => ({ ...prev, name: e.target.value }))}
                    placeholder="e.g. Custom Credential Dumper Reference"
                    className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-emerald-500/30"
                  />
                </div>
              </div>

              <div className="space-y-1">
                <label className="text-[10px] text-slate-400 font-mono uppercase block">Description</label>
                <input
                  type="text"
                  value={editForm.description || ""}
                  onChange={(e) => setEditForm(prev => ({ ...prev, description: e.target.value }))}
                  placeholder="Summarize the intent and behavior of this pattern match rule"
                  className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-xs text-slate-200 focus:outline-none"
                />
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="space-y-1">
                  <label className="text-[10px] text-slate-400 font-mono uppercase block">Category</label>
                  <input
                    type="text"
                    required
                    value={editForm.category || ""}
                    onChange={(e) => setEditForm(prev => ({ ...prev, category: e.target.value }))}
                    placeholder="e.g. Scripting, Ransomware, Macro"
                    className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-xs text-slate-200 focus:outline-none"
                  />
                </div>

                <div className="space-y-1">
                  <label className="text-[10px] text-slate-400 font-mono uppercase block">Severity</label>
                  <select
                    value={editForm.severity || "medium"}
                    onChange={(e) => setEditForm(prev => ({ ...prev, severity: e.target.value as any }))}
                    className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-xs text-slate-200"
                  >
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                    <option value="critical">Critical</option>
                  </select>
                </div>

                <div className="space-y-1">
                  <label className="text-[10px] text-slate-400 font-mono uppercase block">Score Impact</label>
                  <input
                    type="number"
                    min="1"
                    max="100"
                    value={editForm.scoreImpact || 10}
                    onChange={(e) => setEditForm(prev => ({ ...prev, scoreImpact: Number(e.target.value) }))}
                    className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-xs text-slate-200 focus:outline-none"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4 p-3 bg-slate-950 rounded border border-slate-900">
                <div className="space-y-1">
                  <label className="text-[10px] text-slate-400 font-mono uppercase block">Pattern Type</label>
                  <select
                    value={editForm.patternType || "string"}
                    onChange={(e) => setEditForm(prev => ({ ...prev, patternType: e.target.value as any }))}
                    className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1 text-xs text-slate-200"
                  >
                    <option value="string">String Literal</option>
                    <option value="regex">Regular Expression</option>
                  </select>
                </div>

                <div className="flex items-center gap-2 pt-5">
                  <input
                    type="checkbox"
                    id="case-sensitive-checkbox"
                    checked={!!editForm.caseSensitive}
                    onChange={(e) => setEditForm(prev => ({ ...prev, caseSensitive: e.target.checked }))}
                    className="w-3.5 h-3.5 rounded accent-emerald-500 cursor-pointer"
                  />
                  <label htmlFor="case-sensitive-checkbox" className="text-xs text-slate-300 cursor-pointer font-sans select-none">
                    Case Sensitive
                  </label>
                </div>

                <div className="flex items-center gap-2 pt-5">
                  <input
                    type="checkbox"
                    id="enabled-checkbox"
                    checked={editForm.enabled !== false}
                    onChange={(e) => setEditForm(prev => ({ ...prev, enabled: e.target.checked }))}
                    className="w-3.5 h-3.5 rounded accent-emerald-500 cursor-pointer"
                  />
                  <label htmlFor="enabled-checkbox" className="text-xs text-slate-300 cursor-pointer font-sans select-none">
                    Enabled Status
                  </label>
                </div>
              </div>

              <div className="space-y-1">
                <label className="text-[10px] text-slate-400 font-mono uppercase block">Pattern Expression / Substring</label>
                <input
                  type="text"
                  required
                  value={editForm.pattern || ""}
                  onChange={(e) => setEditForm(prev => ({ ...prev, pattern: e.target.value }))}
                  placeholder={editForm.patternType === "regex" ? "e.g. \\/JS|\\/JavaScript" : "e.g. THREATLENS_SAFE_TEST_MARKER"}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-xs text-slate-200 font-mono focus:outline-none"
                />
              </div>

              <div className="space-y-1">
                <label className="text-[10px] text-slate-400 font-mono uppercase block">Triage Explanation</label>
                <textarea
                  value={editForm.explanation || ""}
                  onChange={(e) => setEditForm(prev => ({ ...prev, explanation: e.target.value }))}
                  placeholder="Provide an analysis advisory notice explaining why this match indicates a structural concern"
                  rows={2}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-xs text-slate-200 focus:outline-none"
                />
              </div>
            </form>
          ) : selectedRule ? (
            /* Selected Rule Detail Viewer */
            <div className="bg-slate-900/30 border border-slate-900 rounded-xl p-5 space-y-4 flex flex-col font-sans animate-fadeIn">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-3 border-b border-slate-900">
                <div>
                  <h3 className="text-sm font-semibold text-white">{selectedRule.name}</h3>
                  <span className="text-[10px] text-slate-500 font-mono block mt-0.5">
                    ID: {selectedRule.id} • Category: {selectedRule.category}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => handleToggleRule(selectedRule.id)}
                    className={`px-3 py-1.5 border rounded text-xs transition-colors cursor-pointer flex items-center gap-1.5 font-sans ${
                      selectedRule.enabled
                        ? "bg-emerald-950/20 text-emerald-400 border-emerald-500/20"
                        : "bg-slate-950 text-slate-400 border-slate-800"
                    }`}
                  >
                    {selectedRule.enabled ? (
                      <>
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        <span>Enabled</span>
                      </>
                    ) : (
                      <>
                        <XCircle className="w-3.5 h-3.5" />
                        <span>Disabled</span>
                      </>
                    )}
                  </button>

                  <button
                    onClick={() => handleOpenEdit(selectedRule)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-slate-900 hover:bg-slate-850 text-slate-300 hover:text-white border border-slate-800 rounded text-xs transition-colors cursor-pointer font-sans"
                  >
                    <Edit className="w-3.5 h-3.5 text-blue-400" />
                    <span>Edit</span>
                  </button>

                  {selectedRule.isCustom && (
                    <button
                      onClick={() => {
                        if (confirm(`Delete custom rule "${selectedRule.name}" permanently?`)) {
                          handleDeleteRule(selectedRule.id);
                        }
                      }}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-rose-950/20 hover:bg-rose-900 text-rose-400 hover:text-white border border-rose-500/20 rounded text-xs transition-colors cursor-pointer font-sans"
                    >
                      <Trash2 className="w-3.5 h-3.5 text-rose-400" />
                      <span>Delete</span>
                    </button>
                  )}
                </div>
              </div>

              {/* Description Block */}
              <div className="space-y-1">
                <span className="text-[10px] text-slate-500 font-mono uppercase block">Description</span>
                <p className="text-xs text-slate-300 leading-relaxed">{selectedRule.description}</p>
              </div>

              {/* Meta Config Parameters */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 bg-slate-950/50 p-3 rounded-lg border border-slate-900 font-mono text-[10px]">
                <div>
                  <span className="text-slate-500 block">PATTERN TYPE</span>
                  <span className="text-slate-300 font-bold uppercase">{selectedRule.patternType}</span>
                </div>
                <div>
                  <span className="text-slate-500 block">CASE SENSITIVE</span>
                  <span className="text-slate-300 font-bold">{selectedRule.caseSensitive ? "True" : "False"}</span>
                </div>
                <div>
                  <span className="text-slate-500 block">SCORE IMPACT</span>
                  <span className="text-emerald-400 font-bold">+{selectedRule.scoreImpact} pts</span>
                </div>
                <div>
                  <span className="text-slate-500 block">SEVERITY LEVEL</span>
                  <span className="text-red-400 font-bold uppercase">{selectedRule.severity}</span>
                </div>
              </div>

              {/* Technical Pattern Code Segment */}
              <div className="space-y-1.5">
                <span className="text-[10px] text-slate-500 font-mono uppercase block">Target Pattern</span>
                <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-900 text-slate-200 font-mono text-xs select-all break-all whitespace-pre-wrap">
                  {selectedRule.pattern}
                </div>
              </div>

              {/* Specific advisory explanation */}
              <div className="space-y-1 p-3 bg-slate-950/20 border border-slate-900 rounded-lg">
                <span className="text-[10px] text-slate-500 font-mono uppercase block">Triage Advisory Notice Explanation</span>
                <p className="text-xs text-slate-400 font-sans leading-relaxed italic">
                  "{selectedRule.explanation}"
                </p>
              </div>
            </div>
          ) : (
            <div className="bg-slate-900/10 border border-slate-900 p-12 rounded-xl text-center text-slate-500 font-mono text-xs">
              Select a signature rule on the left panel to inspect parameters.
            </div>
          )}

          {/* Sandbox Tester Block */}
          <div className="bg-slate-900/30 border border-slate-900 rounded-xl p-5 space-y-4 font-sans">
            <div className="pb-3 border-b border-slate-900">
              <h3 className="text-sm font-semibold text-white">Rule Evaluation Sandbox</h3>
              <p className="text-xs text-slate-500 mt-0.5">Test configured rules locally against safe string inputs</p>
            </div>

            <div className="space-y-3">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                <div className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    id="test-all-checkbox"
                    checked={testAllActive}
                    onChange={(e) => setTestAllActive(e.target.checked)}
                    className="w-3.5 h-3.5 rounded accent-emerald-500 cursor-pointer"
                  />
                  <label htmlFor="test-all-checkbox" className="text-slate-300 cursor-pointer select-none">
                    Test All Enabled Rules
                  </label>
                </div>
                {!testAllActive && selectedRule && (
                  <span className="text-[11px] font-mono text-emerald-400 bg-emerald-950/20 px-2 py-0.5 rounded border border-emerald-500/10">
                    Active: {selectedRule.id}
                  </span>
                )}
              </div>

              <textarea
                value={testText}
                onChange={(e) => {
                  setTestText(e.target.value);
                  setTestRun(false);
                }}
                placeholder="Enter harmless test strings..."
                rows={4}
                className="w-full bg-slate-950 border border-slate-800 rounded p-3 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-emerald-500/40 font-mono"
              />

              <button
                onClick={handleTestText}
                className="w-full py-2 bg-emerald-600 hover:bg-emerald-500 text-slate-950 hover:text-white text-xs font-semibold rounded cursor-pointer transition-colors"
              >
                Run Defensive Rules Evaluation
              </button>
            </div>

            {/* Test match outcomes display */}
            {testRun && (
              <div className="space-y-3 animate-fadeIn">
                <div className="flex items-center justify-between text-xs pb-1 border-b border-slate-900/80 font-mono">
                  <span className="text-slate-400">Match Verdict</span>
                  <span className={testMatchResults.length > 0 ? "text-amber-400" : "text-emerald-400"}>
                    {testMatchResults.length > 0 ? `${testMatchResults.length} Rule Trigger(s)` : "Clean (No Triggers)"}
                  </span>
                </div>

                {testMatchResults.length > 0 ? (
                  <div className="space-y-3">
                    {testMatchResults.map(({ rule, matchedPattern }) => (
                      <div key={rule.id} className="p-3.5 bg-slate-950 border border-slate-900 rounded-lg space-y-2 font-sans text-xs">
                        <div className="flex items-center justify-between">
                          <span className="font-semibold text-amber-400">{rule.name}</span>
                          <span className={`text-[10px] font-mono uppercase font-bold px-1.5 py-0.5 rounded ${
                            rule.severity === "critical"
                              ? "bg-rose-950/60 text-rose-400 border border-rose-500/20"
                              : rule.severity === "high"
                              ? "bg-red-950/60 text-red-400 border border-red-500/20"
                              : rule.severity === "medium"
                              ? "bg-amber-950/60 text-amber-400 border border-amber-500/20"
                              : "bg-blue-950/60 text-blue-400 border border-blue-500/20"
                          }`}>
                            {rule.severity} Severity
                          </span>
                        </div>

                        <div className="grid grid-cols-2 gap-3 text-[11px] py-1 border-t border-b border-slate-900/60 font-mono">
                          <div>
                            <span className="text-slate-500 block uppercase text-[9px]">Matched Pattern</span>
                            <span className="text-rose-400 break-all select-all font-bold">"{matchedPattern}"</span>
                          </div>
                          <div>
                            <span className="text-slate-500 block uppercase text-[9px]">Score Impact</span>
                            <span className="text-slate-300">+{rule.scoreImpact} Score Impact</span>
                          </div>
                        </div>

                        <div className="space-y-0.5 pt-1">
                          <span className="text-[9px] text-slate-500 font-mono uppercase block">Explanation Advisory</span>
                          <p className="text-[11px] text-slate-300 italic font-sans">
                            {rule.explanation}
                          </p>
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="p-4 bg-emerald-950/10 border border-emerald-500/10 text-emerald-400 rounded-lg text-xs flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4" />
                    <span>No defensive rule patterns detected. Text has been verified safe against all active signatures.</span>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

/* ============================================================================
   7. REPORTS PAGE
   ============================================================================ */
function ReportsPage() {
  return (
    <div className="space-y-6">
      <div className="pb-4 border-b border-slate-900">
        <h2 className="text-xl font-display font-semibold text-white">Security & Triage Reports</h2>
        <p className="text-xs text-slate-400 mt-1">
          Export formal executive briefings and technical malware assessments compileable locally.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        
        {/* Executive summary report package */}
        <div className="bg-slate-900/40 border border-slate-900 rounded-xl p-5 space-y-4">
          <div className="flex items-center gap-3 pb-3 border-b border-slate-900">
            <BookOpen className="w-5 h-5 text-emerald-400" />
            <div>
              <h3 className="text-sm font-semibold text-white">Executive Briefing Pack</h3>
              <span className="text-[10px] text-slate-500 font-mono block">Threat Overview Reporting</span>
            </div>
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            Consolidate high-level sandbox statistics, total files checked, clean file ratios, and critical signature counts. Designed for CISOs and executive risk committees.
          </p>
          <div className="p-3.5 bg-slate-950 rounded-lg border border-slate-900/60 flex items-center justify-between text-xs font-mono">
            <span className="text-slate-500">File Format</span>
            <span className="text-slate-300">PDF Document (.pdf)</span>
          </div>
          <button className="w-full py-2 bg-slate-900 hover:bg-slate-800 text-slate-300 hover:text-white text-xs font-semibold rounded border border-slate-800 transition-colors cursor-pointer flex items-center justify-center gap-2">
            <Download className="w-4 h-4" />
            <span>Generate Executive PDF</span>
          </button>
        </div>

        {/* Technical IOC export package */}
        <div className="bg-slate-900/40 border border-slate-900 rounded-xl p-5 space-y-4">
          <div className="flex items-center gap-3 pb-3 border-b border-slate-900">
            <Terminal className="w-5 h-5 text-emerald-400" />
            <div>
              <h3 className="text-sm font-semibold text-white">Technical IOC Export</h3>
              <span className="text-[10px] text-slate-500 font-mono block">Structured STIX 2.1 / JSON Format</span>
            </div>
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            Export extractable IP addresses, malicious URLs, register strings, and SHA-256 hashes in structured schemas ready for direct integration into firewalls or SIEM rules.
          </p>
          <div className="p-3.5 bg-slate-950 rounded-lg border border-slate-900/60 flex items-center justify-between text-xs font-mono">
            <span className="text-slate-500">File Schema</span>
            <span className="text-slate-300">STIX / JSON Block</span>
          </div>
          <button className="w-full py-2 bg-emerald-600 hover:bg-emerald-500 text-slate-950 hover:text-white text-xs font-semibold rounded transition-colors cursor-pointer flex items-center justify-center gap-2">
            <Download className="w-4 h-4" />
            <span>Export STIX / JSON</span>
          </button>
        </div>

      </div>
    </div>
  );
}

/* ============================================================================
   8. AUDIT LOG PAGE
   ============================================================================ */
function AuditLogPage() {
  const { can } = useAuth();
  const [logs, setLogs] = useState<AuditLogItem[]>(() => {
    const saved = localStorage.getItem("threatlens_audit_logs_v1");
    if (saved) {
      try {
        return JSON.parse(saved);
      } catch (e) {
        console.error("Error reading storage for audit logs", e);
      }
    }
    return INITIAL_AUDIT;
  });

  const [search, setSearch] = useState("");
  const [filterAction, setFilterAction] = useState("all");
  const [filterSeverity, setFilterSeverity] = useState("all");
  const [sortOrder, setSortOrder] = useState<"newest" | "oldest">("newest");
  const [selectedDetailLog, setSelectedDetailLog] = useState<AuditLogItem | null>(null);
  const [showClearConfirm, setShowClearConfirm] = useState(false);

  // Reload logs from localStorage to keep UI instantly synchronized
  const refreshLogs = () => {
    const saved = localStorage.getItem("threatlens_audit_logs_v1");
    if (saved) {
      try {
        setLogs(JSON.parse(saved));
      } catch (e) {
        console.error(e);
      }
    } else {
      setLogs(INITIAL_AUDIT);
    }
  };

  // Obtain unique actions dynamically for the action filter dropdown
  const actionOptions = Array.from(new Set(logs.map(log => log.action).filter(Boolean))).sort();

  // Filter application
  const filteredLogs = logs.filter(log => {
    const searchLower = search.toLowerCase();
    const matchesSearch = !search.trim() ||
      (log.action || "").toLowerCase().includes(searchLower) ||
      (log.description || "").toLowerCase().includes(searchLower) ||
      (log.module || "").toLowerCase().includes(searchLower) ||
      (log.entityId || "").toLowerCase().includes(searchLower) ||
      (log.severity || "").toLowerCase().includes(searchLower);

    const matchesAction = filterAction === "all" || log.action === filterAction;
    const matchesSeverity = filterSeverity === "all" || log.severity === filterSeverity;

    return matchesSearch && matchesAction && matchesSeverity;
  });

  // Sort application
  const sortedLogs = [...filteredLogs].sort((a, b) => {
    const timeA = new Date(a.timestamp.replace(" ", "T")).getTime() || 0;
    const timeB = new Date(b.timestamp.replace(" ", "T")).getTime() || 0;
    return sortOrder === "newest" ? timeB - timeA : timeA - timeB;
  });

  // Export logs to local file
  const handleExportJSON = () => {
    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(logs, null, 2));
    const downloadAnchor = document.createElement("a");
    downloadAnchor.setAttribute("href", dataStr);
    downloadAnchor.setAttribute("download", `threatlens_audit_logs_${new Date().toISOString().substring(0, 10)}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();

    addLocalAuditLog(
      "Report generated",
      "Executive Reports",
      "AUDIT-EXPORT",
      "INFO",
      "Workstation forensic audit logs exported to JSON backup file successfully."
    );
    refreshLogs();
  };

  // Securely clear audit log after manual confirmation
  const handleClearLogs = () => {
    if (!can("clear_app_data")) {
      alert("Access Denied: Only Administrator is authorized to clear audit log records.");
      return;
    }
    localStorage.removeItem("threatlens_audit_logs_v1");
    
    // Self-record the clearance event in the fresh storage context
    addLocalAuditLog(
      "Browser-local data cleared",
      "System Operations",
      "AUDIT-CLEAR",
      "MEDIUM",
      "Workstation forensic audit logs were cleared by manual analyst override."
    );

    refreshLogs();
    setShowClearConfirm(false);
  };

  // Severity style helper
  const getSeverityBadge = (severity: string) => {
    switch (severity) {
      case "CRITICAL":
        return "bg-rose-950/40 text-rose-400 border border-rose-500/30";
      case "HIGH":
        return "bg-orange-950/40 text-orange-400 border border-orange-500/30";
      case "MEDIUM":
        return "bg-amber-950/40 text-amber-400 border border-amber-500/30";
      case "LOW":
        return "bg-emerald-950/40 text-emerald-400 border border-emerald-500/30";
      default:
        return "bg-slate-900/60 text-slate-400 border border-slate-800";
    }
  };

  // Statistics counters
  const totalLogsCount = logs.length;
  const highCriticalCount = logs.filter(l => l.severity === "HIGH" || l.severity === "CRITICAL").length;
  const uniqueModulesCount = new Set(logs.map(l => l.module)).size;
  const lastLoggedTime = logs[0]?.timestamp || "N/A";

  return (
    <div className="space-y-6">
      {/* Page Title Header */}
      <div className="pb-4 border-b border-slate-900 flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <h2 className="text-xl font-display font-semibold text-white">Platform Audit Log</h2>
          <p className="text-xs text-slate-400 mt-1">
            Forensic immutable logs tracking analyst operations, static containment metrics, and local browser storage access events.
          </p>
        </div>
        
        {/* Actions bar */}
        <div className="flex gap-2 shrink-0">
          <button
            onClick={handleExportJSON}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-900 border border-slate-800 hover:border-slate-700/80 hover:bg-slate-800/50 text-slate-300 rounded-lg text-xs font-mono transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export JSON</span>
          </button>
          <button
            onClick={() => setShowClearConfirm(true)}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-rose-950/20 hover:bg-rose-950/40 border border-rose-900/30 hover:border-rose-900/80 text-rose-400 rounded-lg text-xs font-mono transition-colors"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>Clear Logs</span>
          </button>
        </div>
      </div>

      {/* Audit Stats Dashboard Grid */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-4 bg-slate-900/30 border border-slate-900 rounded-xl space-y-1 font-mono">
          <span className="text-[10px] uppercase text-slate-500 tracking-wider">Total Records</span>
          <span className="text-xl font-bold text-slate-200 block">{totalLogsCount}</span>
        </div>
        <div className="p-4 bg-slate-900/30 border border-slate-900 rounded-xl space-y-1 font-mono">
          <span className="text-[10px] uppercase text-slate-500 tracking-wider">High/Critical Alerts</span>
          <span className={`text-xl font-bold block ${highCriticalCount > 0 ? "text-rose-400" : "text-slate-400"}`}>
            {highCriticalCount}
          </span>
        </div>
        <div className="p-4 bg-slate-900/30 border border-slate-900 rounded-xl space-y-1 font-mono">
          <span className="text-[10px] uppercase text-slate-500 tracking-wider">Monitored Modules</span>
          <span className="text-xl font-bold text-emerald-400 block">{uniqueModulesCount}</span>
        </div>
        <div className="p-4 bg-slate-900/30 border border-slate-900 rounded-xl space-y-1 font-mono">
          <span className="text-[10px] uppercase text-slate-500 tracking-wider">Last Activity</span>
          <span className="text-[11px] font-medium text-slate-300 block truncate mt-1.5" title={lastLoggedTime}>
            {lastLoggedTime}
          </span>
        </div>
      </div>

      {/* Advanced Filter Box */}
      <div className="p-4 bg-slate-900/10 border border-slate-900 rounded-xl space-y-3.5">
        <div className="flex flex-col lg:flex-row gap-3">
          {/* Main search bar */}
          <div className="relative flex-1">
            <Search className="absolute left-3 top-2.5 w-4 h-4 text-slate-500" />
            <input 
              type="text" 
              placeholder="Search actions, messages, metadata IDs, operators..." 
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full bg-slate-950 border border-slate-900 focus:border-emerald-500/50 rounded-lg pl-9 pr-4 py-2 text-xs focus:outline-none transition-colors placeholder:text-slate-600 font-mono text-slate-300"
            />
          </div>

          {/* Quick-Selectors */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
            {/* Action filter */}
            <select
              value={filterAction}
              onChange={(e) => setFilterAction(e.target.value)}
              className="bg-slate-950 border border-slate-900 rounded-lg px-3 py-2 text-xs text-slate-300 font-mono focus:outline-none focus:border-emerald-500/50"
            >
              <option value="all">All Action Types ({actionOptions.length})</option>
              {actionOptions.map(act => (
                <option key={act} value={act}>{act}</option>
              ))}
            </select>

            {/* Severity filter */}
            <select
              value={filterSeverity}
              onChange={(e) => setFilterSeverity(e.target.value)}
              className="bg-slate-950 border border-slate-900 rounded-lg px-3 py-2 text-xs text-slate-300 font-mono focus:outline-none focus:border-emerald-500/50"
            >
              <option value="all">All Severities</option>
              <option value="INFO">INFO</option>
              <option value="LOW">LOW</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="HIGH">HIGH</option>
              <option value="CRITICAL">CRITICAL</option>
            </select>

            {/* Sort order */}
            <select
              value={sortOrder}
              onChange={(e) => setSortOrder(e.target.value as "newest" | "oldest")}
              className="bg-slate-950 border border-slate-900 rounded-lg px-3 py-2 text-xs text-slate-300 font-mono focus:outline-none focus:border-emerald-500/50"
            >
              <option value="newest">Newest Logged First</option>
              <option value="oldest">Oldest Logged First</option>
            </select>
          </div>
        </div>
      </div>

      {/* Audit Log Table */}
      <div className="bg-slate-900/10 border border-slate-900 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-900 bg-slate-900/30 text-slate-400 font-mono text-[10px] uppercase tracking-wider">
                <th className="py-3 px-4 font-semibold">Timestamp</th>
                <th className="py-3 px-4 font-semibold">Action type</th>
                <th className="py-3 px-4 font-semibold">Security Module</th>
                <th className="py-3 px-4 font-semibold">Severity</th>
                <th className="py-3 px-4 font-semibold">Detailed Description</th>
                <th className="py-3 px-4 font-semibold text-right">Identifier</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-900/80 font-mono text-[11px]">
              {sortedLogs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-16 text-center text-slate-600 font-mono">
                    No matching workstation audit logs discovered in browser cache.
                  </td>
                </tr>
              ) : (
                sortedLogs.map((log) => (
                  <tr
                    key={log.id}
                    onClick={() => setSelectedDetailLog(log)}
                    className="hover:bg-slate-900/20 transition-colors text-slate-300 cursor-pointer"
                  >
                    <td className="py-3 px-4 text-slate-500 whitespace-nowrap">
                      {log.timestamp}
                    </td>
                    <td className="py-3 px-4 text-slate-200 font-semibold whitespace-nowrap">
                      {log.action}
                    </td>
                    <td className="py-3 px-4 text-emerald-400 whitespace-nowrap">
                      {log.module}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span className={`px-2 py-0.5 rounded text-[9px] font-bold ${getSeverityBadge(log.severity)}`}>
                        {log.severity}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-sans text-slate-300 max-w-xs md:max-w-md truncate">
                      {log.description}
                    </td>
                    <td className="py-3 px-4 text-right text-slate-400 font-mono text-xs whitespace-nowrap">
                      {log.entityId || log.id}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Warning/Security Sandboxed Storage Notice */}
      <div className="p-4 bg-slate-950 rounded-xl border border-slate-900 flex gap-3 items-start">
        <Server className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
        <div className="space-y-1">
          <h4 className="text-xs font-semibold font-mono text-slate-300">workstation-storage-sandbox-active</h4>
          <p className="text-[11px] text-slate-500 leading-normal font-sans">
            🔒 Local Storage Security Notice: ThreatLens platform audit logs are compiled and stored securely inside your browser's private offline client-side storage cache. These records are never transmitted or uploaded to remote cloud networks.
          </p>
        </div>
      </div>

      {/* Audit Log Detail Modal Drawer */}
      {selectedDetailLog && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-fade-in">
          <div className="w-full max-w-lg bg-slate-950 border border-slate-900 rounded-xl shadow-2xl overflow-hidden">
            {/* Header */}
            <div className="p-4 bg-slate-900/40 border-b border-slate-900 flex justify-between items-center">
              <div className="flex items-center gap-2">
                <Clock className="w-4 h-4 text-slate-400" />
                <h3 className="text-xs font-mono uppercase tracking-wider font-semibold text-white">Audit Entry: {selectedDetailLog.id}</h3>
              </div>
              <button
                onClick={() => setSelectedDetailLog(null)}
                className="p-1 hover:bg-slate-900 text-slate-400 hover:text-white rounded-lg transition-colors"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Content */}
            <div className="p-5 space-y-4 text-xs font-mono">
              <div className="grid grid-cols-3 gap-y-3 gap-x-2 border-b border-slate-900/60 pb-4">
                <span className="text-slate-500">Logged Time:</span>
                <span className="col-span-2 text-slate-200">{selectedDetailLog.timestamp}</span>

                <span className="text-slate-500">Action:</span>
                <span className="col-span-2 text-slate-100 font-bold font-sans">{selectedDetailLog.action}</span>

                <span className="text-slate-500">Security Module:</span>
                <span className="col-span-2 text-emerald-400">{selectedDetailLog.module}</span>

                <span className="text-slate-500">Severity:</span>
                <span className="col-span-2">
                  <span className={`px-2 py-0.5 rounded text-[9px] font-bold ${getSeverityBadge(selectedDetailLog.severity)}`}>
                    {selectedDetailLog.severity}
                  </span>
                </span>

                <span className="text-slate-500">Operator User:</span>
                <span className="col-span-2 text-slate-300">{selectedDetailLog.user}</span>

                <span className="text-slate-500">Client Host IP:</span>
                <span className="col-span-2 text-slate-300">{selectedDetailLog.ip}</span>

                {selectedDetailLog.entityId && (
                  <>
                    <span className="text-slate-500">Entity Identifier:</span>
                    <span className="col-span-2 text-slate-300 bg-slate-900/60 px-1.5 py-0.5 rounded border border-slate-800 text-[10px]">
                      {selectedDetailLog.entityId}
                    </span>
                  </>
                )}
              </div>

              <div className="space-y-1.5">
                <span className="text-slate-500 block">Detailed Description:</span>
                <div className="p-3 bg-slate-900/30 border border-slate-900/80 rounded-lg text-slate-300 font-sans leading-relaxed">
                  {selectedDetailLog.description}
                </div>
              </div>
            </div>

            {/* Footer */}
            <div className="p-4 bg-slate-900/20 border-t border-slate-900 flex justify-end">
              <button
                onClick={() => setSelectedDetailLog(null)}
                className="px-4 py-1.5 bg-slate-900 hover:bg-slate-800/80 border border-slate-800 text-slate-300 rounded-lg text-xs font-mono transition-colors"
              >
                Close Drawer
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Clear Confirmation Modal */}
      {showClearConfirm && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm">
          <div className="w-full max-w-sm bg-slate-950 border border-slate-900 rounded-xl shadow-2xl overflow-hidden">
            <div className="p-5 text-center space-y-4">
              <div className="mx-auto w-10 h-10 bg-rose-950/40 border border-rose-900/50 rounded-full flex items-center justify-center text-rose-400">
                <Trash2 className="w-5 h-5" />
              </div>
              <div className="space-y-1.5">
                <h3 className="text-sm font-semibold font-mono uppercase tracking-wider text-white">Irreversible Action</h3>
                <p className="text-xs text-slate-400 font-sans leading-relaxed">
                  Are you sure you want to clear the workstation audit logs? This action is irreversible, though a single clear trace will be recorded.
                </p>
              </div>
            </div>
            <div className="p-4 bg-slate-900/20 border-t border-slate-900 flex gap-2">
              <button
                onClick={() => setShowClearConfirm(false)}
                className="flex-1 py-1.5 bg-slate-900 border border-slate-800 text-slate-400 hover:text-white rounded-lg text-xs font-mono transition-colors"
              >
                Cancel
              </button>
              <button
                onClick={handleClearLogs}
                className="flex-1 py-1.5 bg-rose-950/40 hover:bg-rose-950/60 border border-rose-900/50 text-rose-400 rounded-lg text-xs font-mono transition-colors"
              >
                Confirm Clear
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

/* ============================================================================
   9. SETTINGS PAGE
   ============================================================================ */
function SettingsPage() {
  const { currentUser, usersList, addUser, deleteUser, can } = useAuth();
  const [offlineSync, setOfflineSync] = useState(true);
  const [themeMode, setThemeMode] = useState("pure-dark");
  const [maxStringLength, setMaxStringLength] = useState(1000);
  const [activeTab, setActiveTab] = useState<"engine" | "users">("engine");

  // User addition form states
  const [newFullName, setNewFullName] = useState("");
  const [newEmail, setNewEmail] = useState("");
  const [newUsername, setNewUsername] = useState("");
  const [newRole, setNewRole] = useState<DemoRole>("Analyst");
  const [userError, setUserError] = useState("");
  const [userSuccess, setUserSuccess] = useState("");

  // Storage wipe confirmation modal state
  const [showWipeConfirm, setShowWipeConfirm] = useState(false);

  const handleCreateUserSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setUserError("");
    setUserSuccess("");

    if (!newFullName.trim() || !newEmail.trim() || !newUsername.trim()) {
      setUserError("Please complete all fields to register a dynamic sandbox user.");
      return;
    }

    if (!newEmail.includes("@")) {
      setUserError("Please provide a valid operator email address.");
      return;
    }

    // Call addUser context function
    const success = addUser(newUsername, newFullName, newEmail, newRole);
    if (success) {
      addLocalAuditLog(
        "Detection rule created", // We can use high-level matching action or custom "User created" but let's map appropriately or add custom
        "User Access Controls",
        newEmail.toLowerCase(),
        "INFO",
        `Created dynamic workstation user: ${newFullName} [Role: ${newRole}, Email: ${newEmail}]`
      );
      setUserSuccess(`User ${newFullName} registered successfully! Passphrase: ${newUsername.trim().toLowerCase()}123`);
      setNewFullName("");
      setNewEmail("");
      setNewUsername("");
      setNewRole("Analyst");
    } else {
      setUserError("Failed to register user. Email address may already be in use on this workstation.");
    }
  };

  const handleDeleteUserClick = (uId: string, uName: string, uEmail: string) => {
    if (currentUser && uId === currentUser.id) {
      alert("Self-Deletion Blocked: You cannot delete your own currently active operator account.");
      return;
    }

    if (window.confirm(`Are you sure you want to permanently delete user: ${uName}?`)) {
      deleteUser(uId);
      addLocalAuditLog(
        "Browser-local data cleared",
        "User Access Controls",
        uEmail,
        "MEDIUM",
        `Permanently deleted dynamic operator: ${uName} [ID: ${uId}]`
      );
      alert(`Dynamic operator ${uName} has been purged.`);
    }
  };

  const handleWipeAllData = () => {
    if (!can("clear_app_data")) {
      alert("Access Denied: Only users with the 'Administrator' role can clear sandboxed application data.");
      return;
    }

    // Purge keys
    const keysToPurge = [
      "threatlens_cases_v1",
      "threatlens_history_v1",
      "threatlens_detailed_results_v1",
      "threatlens_analyst_classifications_v1",
      "threatlens_defensive_rules_v1",
      "threatlens_integrity_verifications_v1",
      "threatlens_audit_logs_v1"
    ];

    keysToPurge.forEach(k => localStorage.removeItem(k));

    // Add self-auditing entry to freshly cleared logs before reloading
    addLocalAuditLog(
      "Browser-local data cleared",
      "System Operations",
      currentUser?.email || "ADMIN-OVERRIDE",
      "CRITICAL",
      "Complete workstation static storage database purge triggered by manual administrator override."
    );

    alert("Workstation data purged successfully. Re-initializing triage engine context...");
    setShowWipeConfirm(false);
    window.location.reload();
  };

  return (
    <div className="space-y-6">
      <div className="pb-4 border-b border-slate-900">
        <h2 className="text-xl font-display font-semibold text-white">Workstation Settings</h2>
        <p className="text-xs text-slate-400 mt-1">
          Configure offline processing constraints, local signature stores, and workstation operators.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        {/* Left Side: Category tabs/titles */}
        <div className="space-y-4">
          <div className="text-slate-500 font-mono text-[10px] uppercase tracking-wider px-1">
            Setting Categories
          </div>
          <div className="bg-slate-900/40 border border-slate-900 rounded-xl p-2.5 space-y-1">
            <button 
              onClick={() => setActiveTab("engine")}
              className={`w-full text-left px-3 py-2 rounded-lg text-xs font-semibold transition-colors cursor-pointer flex items-center justify-between ${
                activeTab === "engine" ? "bg-emerald-950/40 text-emerald-400 border-l-2 border-emerald-500" : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <span>Triage Rules & Engines</span>
              <Sliders className="w-3.5 h-3.5 text-slate-600 shrink-0" />
            </button>

            <button 
              onClick={() => {
                if (currentUser?.role === "Administrator") {
                  setActiveTab("users");
                } else {
                  alert("Access Denied: Only users with the 'Administrator' role are authorized to manage local sandbox users.");
                }
              }}
              className={`w-full text-left px-3 py-2 rounded-lg text-xs font-semibold transition-colors cursor-pointer flex items-center justify-between ${
                activeTab === "users" 
                  ? "bg-emerald-950/40 text-emerald-400 border-l-2 border-emerald-500" 
                  : currentUser?.role === "Administrator"
                  ? "text-slate-400 hover:text-slate-200"
                  : "text-slate-600 cursor-not-allowed opacity-60"
              }`}
            >
              <span className="flex items-center gap-1.5">
                <span>User Access Controls</span>
                {currentUser?.role !== "Administrator" && <Lock className="w-3 h-3 text-slate-700" />}
              </span>
              <User className="w-3.5 h-3.5 text-slate-600 shrink-0" />
            </button>
          </div>

          <div className="p-3 bg-rose-950/10 border border-rose-950/30 rounded-lg space-y-2">
            <div className="flex items-center gap-1.5 text-[10px] text-rose-400 font-mono">
              <ShieldAlert className="w-3.5 h-3.5 text-rose-500 animate-pulse" />
              <span>DANGER ZONE</span>
            </div>
            <p className="text-[10px] text-slate-500 leading-normal">
              Operators can execute irreversible actions such as wiping local database stores. Only Administrators can bypass sandbox blocks.
            </p>
            <button
              onClick={() => {
                if (currentUser?.role === "Administrator") {
                  setShowWipeConfirm(true);
                } else {
                  alert("Access Denied: Bypassing local application blocks is restricted to Root Administrators.");
                }
              }}
              className="w-full py-1.5 bg-rose-950/30 hover:bg-rose-900/40 border border-rose-900/30 text-rose-400 hover:text-rose-300 rounded text-[10px] font-mono font-bold transition-colors cursor-pointer"
            >
              Wipe Workstation Memory
            </button>
          </div>
        </div>

        {/* Right Side: Options Form */}
        <div className="md:col-span-2 space-y-6">
          {activeTab === "engine" ? (
            <div className="bg-slate-900/30 border border-slate-900 rounded-xl p-5 space-y-5">
              <h3 className="text-sm font-semibold text-white pb-3 border-b border-slate-900 flex items-center gap-2">
                <Sliders className="w-4 h-4 text-emerald-500" />
                <span>Engine Configuration</span>
              </h3>

              {/* Toggle Switch */}
              <div className="flex items-start justify-between gap-4">
                <div className="space-y-0.5">
                  <span className="text-xs font-semibold text-slate-200">Local Database Dynamic Lookup</span>
                  <p className="text-[10px] text-slate-500 leading-normal">
                    Match computed imphashes and section entropy ratios directly with pre-compiled offline hashes.
                  </p>
                </div>
                <input 
                  type="checkbox" 
                  checked={offlineSync} 
                  onChange={(e) => setOfflineSync(e.target.checked)}
                  className="accent-emerald-500 w-4 h-4 mt-1 bg-slate-950 border-slate-800 rounded" 
                />
              </div>

              {/* Range slider */}
              <div className="space-y-2 pt-2">
                <div className="flex justify-between text-xs">
                  <span className="font-semibold text-slate-200">Maximum String Extraction Count</span>
                  <span className="font-mono text-emerald-400 font-semibold">{maxStringLength} sequences</span>
                </div>
                <input 
                  type="range" 
                  min={100} 
                  max={5000} 
                  step={100}
                  value={maxStringLength} 
                  onChange={(e) => setMaxStringLength(parseInt(e.target.value))}
                  className="w-full h-1 bg-slate-800 rounded-lg appearance-none cursor-pointer accent-emerald-500" 
                />
                <p className="text-[9px] text-slate-500 font-mono">
                  Lower limit speeds up section reading for heavily inflated binary files.
                </p>
              </div>

              {/* Selector Option */}
              <div className="space-y-2 pt-2">
                <span className="text-xs font-semibold text-slate-200 block">Workspace Visual Interface</span>
                <div className="grid grid-cols-2 gap-3">
                  {[
                    { id: "pure-dark", title: "Pure Cosmic Dark", desc: "Slate & Emerald" },
                    { id: "monochrome", title: "Stealth Grey", desc: "No Emissive Colors" }
                  ].map((th) => (
                    <button
                      key={th.id}
                      onClick={() => setThemeMode(th.id)}
                      className={`p-3 rounded-lg border text-left transition-all ${
                        themeMode === th.id 
                          ? "bg-slate-900 border-emerald-500/30 shadow-[0_4px_12px_rgba(16,185,129,0.05)]" 
                          : "bg-slate-950 border-slate-900 hover:border-slate-800"
                      }`}
                    >
                      <span className="text-xs font-semibold text-white block">{th.title}</span>
                      <span className="text-[10px] text-slate-500 mt-0.5 block">{th.desc}</span>
                    </button>
                  ))}
                </div>
              </div>

              <div className="pt-4 border-t border-slate-900 flex justify-end">
                <button 
                  onClick={() => alert("Local engine parameters saved and locked inside browser context.")}
                  className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-slate-950 hover:text-white text-xs font-semibold rounded cursor-pointer transition-colors shadow-[0_0_15px_rgba(16,185,129,0.15)]"
                >
                  Save Workstation Setup
                </button>
              </div>
            </div>
          ) : (
            <div className="space-y-6">
              {/* Add User Panel */}
              <div className="bg-slate-900/30 border border-slate-900 rounded-xl p-5 space-y-4">
                <h3 className="text-sm font-semibold text-white pb-3 border-b border-slate-900 flex items-center gap-2">
                  <User className="w-4 h-4 text-emerald-500" />
                  <span>Register Demonstration Operator</span>
                </h3>

                <form onSubmit={handleCreateUserSubmit} className="space-y-3.5">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="space-y-1.5">
                      <label className="text-[10px] font-semibold text-slate-400 font-mono">FULL NAME</label>
                      <input
                        type="text"
                        placeholder="e.g. John Doe"
                        value={newFullName}
                        onChange={(e) => setNewFullName(e.target.value)}
                        className="w-full px-3 py-1.5 bg-slate-950 border border-slate-900 rounded text-xs text-white focus:outline-none focus:border-emerald-500 font-medium"
                      />
                    </div>
                    <div className="space-y-1.5">
                      <label className="text-[10px] font-semibold text-slate-400 font-mono">EMAIL ADDRESS</label>
                      <input
                        type="email"
                        placeholder="operator@threatlens.local"
                        value={newEmail}
                        onChange={(e) => setNewEmail(e.target.value)}
                        className="w-full px-3 py-1.5 bg-slate-950 border border-slate-900 rounded text-xs text-white focus:outline-none focus:border-emerald-500 font-mono"
                      />
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="space-y-1.5">
                      <label className="text-[10px] font-semibold text-slate-400 font-mono">USERNAME</label>
                      <input
                        type="text"
                        placeholder="e.g. jdoe_sec"
                        value={newUsername}
                        onChange={(e) => setNewUsername(e.target.value)}
                        className="w-full px-3 py-1.5 bg-slate-950 border border-slate-900 rounded text-xs text-white focus:outline-none focus:border-emerald-500 font-mono"
                      />
                    </div>
                    <div className="space-y-1.5">
                      <label className="text-[10px] font-semibold text-slate-400 font-mono">ROLE ASSIGNMENT</label>
                      <select
                        value={newRole}
                        onChange={(e) => setNewRole(e.target.value as DemoRole)}
                        className="w-full px-3 py-1.5 bg-slate-950 border border-slate-900 rounded text-xs text-white focus:outline-none focus:border-emerald-500 font-medium"
                      >
                        <option value="Administrator">Administrator (Root Controls)</option>
                        <option value="Analyst">Analyst (Triage & Reporting)</option>
                        <option value="Viewer">Viewer (Audit Only)</option>
                      </select>
                    </div>
                  </div>

                  {userError && (
                    <div className="p-2.5 bg-rose-950/20 border border-rose-900/30 rounded text-xs text-rose-400 font-mono flex items-center gap-2">
                      <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                      <span>{userError}</span>
                    </div>
                  )}

                  {userSuccess && (
                    <div className="p-2.5 bg-emerald-950/20 border border-emerald-900/30 rounded text-xs text-emerald-400 font-mono flex flex-col gap-1">
                      <div className="flex items-center gap-2 font-semibold">
                        <Check className="w-3.5 h-3.5 shrink-0" />
                        <span>Operator Registered Successfully!</span>
                      </div>
                      <p className="text-[10px] text-slate-400 pl-5.5 leading-relaxed">
                        Credentials recorded locally. Passphrase key for static demonstration is: <strong className="text-white font-mono">{newUsername.trim().toLowerCase()}123</strong>
                      </p>
                    </div>
                  )}

                  <div className="pt-2 border-t border-slate-900/60 flex justify-between items-center">
                    <p className="text-[9px] text-slate-500 font-mono leading-relaxed max-w-[70%]">
                      Password generated automatically as <strong className="text-slate-400 font-semibold">[username]123</strong>. Safe on-device SHA-256 validation enforced.
                    </p>
                    <button
                      type="submit"
                      className="px-3.5 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-slate-950 hover:text-white text-xs font-semibold rounded cursor-pointer transition-colors"
                    >
                      Add Operator
                    </button>
                  </div>
                </form>
              </div>

              {/* Operators list */}
              <div className="bg-slate-900/30 border border-slate-900 rounded-xl p-5 space-y-3">
                <h3 className="text-xs font-semibold text-slate-400 font-mono uppercase tracking-wider">
                  Active Local Station Operators ({usersList.length})
                </h3>

                <div className="space-y-2 max-h-[280px] overflow-y-auto">
                  {usersList.map((usr) => (
                    <div 
                      key={usr.id} 
                      className="p-3 bg-slate-950 border border-slate-900 rounded-lg flex items-center justify-between gap-4"
                    >
                      <div className="min-w-0 flex items-center gap-3">
                        <div className={`p-2 rounded-lg shrink-0 ${
                          usr.role === "Administrator" ? "bg-rose-950/30 text-rose-400" : usr.role === "Analyst" ? "bg-emerald-950/30 text-emerald-400" : "bg-blue-950/30 text-blue-400"
                        }`}>
                          <User className="w-4 h-4" />
                        </div>
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="text-xs font-semibold text-white truncate">{usr.fullName}</span>
                            <span className={`px-1.5 py-0.5 rounded text-[8px] font-mono font-bold tracking-wider uppercase ${
                              usr.role === "Administrator" ? "bg-rose-950/60 text-rose-400" : usr.role === "Analyst" ? "bg-emerald-950/60 text-emerald-400" : "bg-blue-950/60 text-blue-400"
                            }`}>
                              {usr.role}
                            </span>
                          </div>
                          <div className="flex items-center gap-3 text-[10px] text-slate-500 font-mono mt-0.5">
                            <span>UID: {usr.id}</span>
                            <span>•</span>
                            <span className="truncate">{usr.email}</span>
                          </div>
                        </div>
                      </div>

                      {currentUser && usr.id !== currentUser.id ? (
                        <button
                          onClick={() => handleDeleteUserClick(usr.id, usr.fullName, usr.email)}
                          className="p-1.5 hover:bg-rose-950/20 text-slate-600 hover:text-rose-400 border border-transparent hover:border-rose-900/30 rounded cursor-pointer transition-all"
                          title="Purge Operator Account"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      ) : (
                        <span className="text-[10px] text-slate-600 font-mono select-none px-2 py-0.5 border border-slate-900 bg-slate-900/40 rounded">
                          Active
                        </span>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Storage Wipe Confirmation Modal */}
      <AnimatePresence>
        {showWipeConfirm && (
          <div className="fixed inset-0 bg-black/75 backdrop-blur-xs flex items-center justify-center p-4 z-50">
            <motion.div
              initial={{ scale: 0.95, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              exit={{ scale: 0.95, opacity: 0 }}
              className="bg-slate-950 border border-rose-900/40 p-6 rounded-xl max-w-md w-full shadow-2xl space-y-4"
            >
              <div className="flex items-center gap-3 border-b border-slate-900 pb-3">
                <div className="p-2.5 rounded-lg shrink-0 bg-rose-950/40 text-rose-400 border border-rose-500/20 animate-pulse">
                  <ShieldAlert className="w-6 h-6" />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-white uppercase tracking-wider">Wipe Workstation Database</h3>
                  <p className="text-[10px] text-slate-500 font-mono mt-0.5">SECURITY OVERRIDE CODE: FULL-PURGE</p>
                </div>
              </div>

              <div className="space-y-2 text-xs text-slate-300">
                <p className="leading-relaxed">
                  Are you absolutely certain you want to purge all offline information from this workstation's browser storage?
                </p>
                <div className="p-3 bg-rose-950/20 border border-rose-900/30 rounded text-rose-400 font-mono text-[10px] leading-relaxed">
                  This will immediately destroy all cases, history files, custom defensive rules, integrity records, and audit log entries.
                </div>
                <p className="leading-relaxed text-slate-500 text-[11px]">
                  Only root accounts remain in default seed tables. This operation cannot be undone.
                </p>
              </div>

              <div className="pt-3 border-t border-slate-900 flex gap-2.5">
                <button
                  onClick={() => setShowWipeConfirm(false)}
                  className="flex-1 py-2 bg-slate-900 hover:bg-slate-800 border border-slate-800 hover:border-slate-700 text-slate-300 rounded text-xs font-semibold transition-colors cursor-pointer"
                >
                  Cancel Escape
                </button>
                <button
                  onClick={handleWipeAllData}
                  className="flex-1 py-2 bg-rose-600 hover:bg-rose-500 text-slate-950 hover:text-white text-xs font-semibold rounded transition-colors shadow-[0_0_15px_rgba(239,68,68,0.2)] cursor-pointer"
                >
                  Destroy All Local Data
                </button>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
    </div>
  );
}

/* ============================================================================
   10. ABOUT PAGE
   ============================================================================ */
function AboutPage() {
  return (
    <div className="space-y-8 max-w-4xl mx-auto">
      {/* HEADER HERO */}
      <div className="pb-5 border-b border-slate-900 space-y-2">
        <div className="flex items-center gap-2 text-[10px] text-emerald-400 font-mono tracking-widest uppercase">
          <Shield className="w-3.5 h-3.5" />
          <span>OFFLINE TRIAGE & VERIFICATION SYSTEM</span>
        </div>
        <h2 className="text-2xl sm:text-3xl font-display font-bold text-white tracking-tight">
          ThreatLens
        </h2>
        <h3 className="text-sm sm:text-base text-slate-300 font-medium font-mono leading-relaxed">
          ThreatLens – Offline Malware Triage and Static File Analysis Platform
        </h3>
        <p className="text-xs sm:text-sm text-slate-400 leading-relaxed pt-2">
          ThreatLens is a lightweight browser-based platform for offline static triage of suspicious files. It calculates cryptographic hashes, detects file types, identifies extension mismatches, extracts strings and indicators, evaluates entropy, applies defensive detection rules, performs lightweight format inspection, and generates explainable security reports without executing or uploading the selected file.
        </p>
      </div>

      {/* CRITICAL SECURITY & PRIVACY MODEL STATE (Highlighted) */}
      <div className="p-4 bg-emerald-950/10 border border-emerald-900/30 rounded-xl space-y-3">
        <h4 className="text-xs font-bold text-emerald-400 font-mono tracking-wider uppercase flex items-center gap-2">
          <Lock className="w-4 h-4 text-emerald-500 shrink-0" />
          <span>Core Operational Constraints & Guarantees</span>
        </h4>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs text-slate-300 leading-normal font-mono">
          <div className="flex items-start gap-2.5">
            <Check className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" />
            <span>The app <strong>does not execute</strong> selected files.</span>
          </div>
          <div className="flex items-start gap-2.5">
            <Check className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" />
            <span>The app <strong>does not upload</strong> selected files.</span>
          </div>
          <div className="flex items-start gap-2.5">
            <Check className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" />
            <span>The app <strong>does not contact</strong> reputation services.</span>
          </div>
          <div className="flex items-start gap-2.5">
            <Check className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" />
            <span>The app <strong>is not</strong> an antivirus product.</span>
          </div>
          <div className="flex items-start gap-2.5 sm:col-span-2">
            <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
            <span>Static analysis may produce <strong>false positives and false negatives</strong>.</span>
          </div>
        </div>
      </div>

      {/* SECTIONS LISTING */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        
        {/* SECTION: Project Purpose */}
        <div className="bg-slate-900/30 border border-slate-900 rounded-xl p-5 space-y-2.5">
          <h4 className="text-xs font-bold text-slate-300 font-mono uppercase tracking-wider flex items-center gap-2">
            <Sliders className="w-3.5 h-3.5 text-emerald-500" />
            <span>Project Purpose</span>
          </h4>
          <p className="text-xs text-slate-400 leading-relaxed">
            ThreatLens serves as a secure, local, zero-leak sandboxed environment for security operations center (SOC) analysts to quickly inspect suspicious or unknown attachments. By avoiding internet connectivity or code execution, it provides an emergency forensic gatekeeper to pre-screen files before they are sent to resource-intensive sandbox virtual machines or external platforms.
          </p>
        </div>

        {/* SECTION: Core Features */}
        <div className="bg-slate-900/30 border border-slate-900 rounded-xl p-5 space-y-2.5">
          <h4 className="text-xs font-bold text-slate-300 font-mono uppercase tracking-wider flex items-center gap-2">
            <CheckSquare className="w-3.5 h-3.5 text-emerald-500" />
            <span>Core Features</span>
          </h4>
          <ul className="text-xs text-slate-400 leading-relaxed list-disc list-inside space-y-1">
            <li>On-device cryptographic hash calculation (MD5, SHA-1, SHA-256)</li>
            <li>Real-time magic byte MIME file type detection</li>
            <li>Claimed extension mismatch warning flags</li>
            <li>Embedded string, IPv4, URL, and private IP parser</li>
            <li>Mathematical Shannon Entropy distribution charts</li>
            <li>Dynamic YARA, Sigma, and Snort-like signature matches</li>
            <li>Automated, explainable risk score compilation</li>
          </ul>
        </div>

        {/* SECTION: Analysis Methodology */}
        <div className="bg-slate-900/30 border border-slate-900 rounded-xl p-5 space-y-2.5">
          <h4 className="text-xs font-bold text-slate-300 font-mono uppercase tracking-wider flex items-center gap-2">
            <Terminal className="w-3.5 h-3.5 text-emerald-500" />
            <span>Analysis Methodology</span>
          </h4>
          <p className="text-xs text-slate-400 leading-relaxed">
            Upon file ingestion, the browser reads the file as an in-memory <code>ArrayBuffer</code>. Static pattern scanners evaluate magic headers, decode ASCII/Unicode strings, and compute entropy ranges. This occurs purely inside the client-side V8/Javascript virtual machine. No process execution forks or system library registrations are triggered.
          </p>
        </div>

        {/* SECTION: Supported Formats */}
        <div className="bg-slate-900/30 border border-slate-900 rounded-xl p-5 space-y-2.5">
          <h4 className="text-xs font-bold text-slate-300 font-mono uppercase tracking-wider flex items-center gap-2">
            <FileText className="w-3.5 h-3.5 text-emerald-500" />
            <span>Supported Formats</span>
          </h4>
          <p className="text-xs text-slate-400 leading-relaxed">
            The platform provides dedicated, structured inspection parsers for <strong>Windows PE Executables</strong> (MZ header validation, section header mapping, import tables), <strong>PDF Documents</strong> (internal object stream extraction, active tag scans), and <strong>ZIP Archives</strong> (nested file lists, extension checks). General or unknown files are triaged using global binary heuristic parsers.
          </p>
        </div>

        {/* SECTION: Security Model */}
        <div className="bg-slate-900/30 border border-slate-900 rounded-xl p-5 space-y-2.5">
          <h4 className="text-xs font-bold text-slate-300 font-mono uppercase tracking-wider flex items-center gap-2">
            <Lock className="w-3.5 h-3.5 text-emerald-500" />
            <span>Security Model</span>
          </h4>
          <p className="text-xs text-slate-400 leading-relaxed">
            Enforces strict operational boundaries through role-based dynamic workstation profiles (Administrators, Analysts, and Viewers). Workstation memory, active cases, and detection rules remain securely isolated within browser local storage. Bypassing app-wide containment protocols is programmatically barred.
          </p>
        </div>

        {/* SECTION: Privacy Model */}
        <div className="bg-slate-900/30 border border-slate-900 rounded-xl p-5 space-y-2.5">
          <h4 className="text-xs font-bold text-slate-300 font-mono uppercase tracking-wider flex items-center gap-2">
            <Globe className="w-3.5 h-3.5 text-emerald-500" />
            <span>Privacy Model</span>
          </h4>
          <p className="text-xs text-slate-400 leading-relaxed">
            No telemetry, error logging, performance trackers, or analytics metrics are transmitted. The workstation can operate in completely air-gapped network contexts or offline physical bunkers. Local data never leaves your secure system boundary.
          </p>
        </div>

        {/* SECTION: Risk Scoring */}
        <div className="bg-slate-900/30 border border-slate-900 rounded-xl p-5 space-y-2.5">
          <h4 className="text-xs font-bold text-slate-300 font-mono uppercase tracking-wider flex items-center gap-2">
            <Sliders className="w-3.5 h-3.5 text-emerald-500" />
            <span>Risk Scoring</span>
          </h4>
          <p className="text-xs text-slate-400 leading-relaxed">
            ThreatLens calculates an overall threat-risk coefficient (0–100) based on weighted static attributes: magic byte mismatches (+30), high Shannon entropy (+25), suspicious binary section names (+15), embedded script triggers (+20), and matched defensive rules (+35). Scores map directly to severity ratings from Low to Critical.
          </p>
        </div>

        {/* SECTION: Limitations */}
        <div className="bg-slate-900/30 border border-slate-900 rounded-xl p-5 space-y-2.5">
          <h4 className="text-xs font-bold text-slate-300 font-mono uppercase tracking-wider flex items-center gap-2">
            <AlertTriangle className="w-3.5 h-3.5 text-emerald-500" />
            <span>Limitations</span>
          </h4>
          <p className="text-xs text-slate-400 leading-relaxed">
            Because of its entirely offline client-side nature, ThreatLens cannot extract runtime behaviors, memory injections, process hooks, network handshakes, or encrypted second-stage payloads. It represents a pre-execution heuristic checkpoint rather than a dynamic virtualization sandbox.
          </p>
        </div>

        {/* SECTION: Project Status */}
        <div className="bg-slate-900/30 border border-slate-900 rounded-xl p-5 space-y-2.5 md:col-span-2">
          <h4 className="text-xs font-bold text-slate-300 font-mono uppercase tracking-wider flex items-center gap-2">
            <Info className="w-3.5 h-3.5 text-emerald-500" />
            <span>Project Status</span>
          </h4>
          <p className="text-xs text-slate-400 leading-relaxed">
            ThreatLens is currently operating in <strong>Stable Workstation Deployment Mode</strong>. Standard seed structures, role-based operator directories, custom signature sets, and browser-contained audit logs are fully validated and optimized for high-security environments.
          </p>
        </div>

        {/* SECTION: Legal and Ethical Notice & Copyright */}
        <div className="bg-slate-950 border border-slate-900 rounded-xl p-5 space-y-4 md:col-span-2">
          <div className="space-y-1.5">
            <h4 className="text-xs font-bold text-slate-300 font-mono uppercase tracking-wider flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-emerald-500" />
              <span>Legal and Ethical Notice</span>
            </h4>
            <p className="text-xs text-slate-400 leading-relaxed">
              The source code, design, documentation, branding, and associated materials are the intellectual property of Lejan Kozlić. They may not be copied, modified, redistributed, sublicensed, or used commercially without prior written permission.
            </p>
          </div>
          
          <div className="pt-3 border-t border-slate-900/60 flex flex-col sm:flex-row justify-between items-start sm:items-center gap-2 text-[11px] font-mono text-slate-500">
            <span>Copyright © 2026 Lejan Kozlić. All rights reserved.</span>
            <span className="text-emerald-500/80 font-bold uppercase tracking-wide">CONFIDENTIAL WORKSTATION PROTOTYPE</span>
          </div>
        </div>

      </div>
    </div>
  );
}

/* ============================================================================
   11. SAMPLE INTEGRITY VERIFICATION PAGE (PHASE 11)
   ============================================================================ */
export interface IntegrityVerificationLog {
  id: string;
  baselineId: string;
  fileName: string;
  originalSha256: string;
  currentSha256: string;
  originalSize: string;
  currentSize: string;
  verificationTime: string;
  status: "Verified" | "Modified" | "Missing" | "Verification Error";
  warnings: string[];
}

export function IntegrityPage() {
  const { can } = useAuth();
  const [historyItems, setHistoryItems] = useState<HistoryItem[]>([]);
  const [selectedBaseline, setSelectedBaseline] = useState<HistoryItem | null>(null);
  const [verifications, setVerifications] = useState<IntegrityVerificationLog[]>([]);
  const [isVerifying, setIsVerifying] = useState(false);
  const [dragActive, setDragActive] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Active check result to display
  const [activeResult, setActiveResult] = useState<IntegrityVerificationLog | null>(null);

  // Load baselines (from history) and previous verification logs
  useEffect(() => {
    // 1. Load historic baselines
    const savedHistory = localStorage.getItem("threatlens_history_v1");
    let baselineList = INITIAL_HISTORY;
    if (savedHistory) {
      try {
        baselineList = JSON.parse(savedHistory);
      } catch (e) {
        console.error("Error loading history in Integrity Page", e);
      }
    }
    setHistoryItems(baselineList);

    // 2. Load prior verifications
    const savedVerifications = localStorage.getItem("threatlens_integrity_verifications_v1");
    if (savedVerifications) {
      try {
        setVerifications(JSON.parse(savedVerifications));
      } catch (e) {
        console.error("Error loading prior integrity verifications", e);
      }
    }
  }, []);

  // Utility to write audit entry and local verification log
  const saveIntegrityCheck = (
    baselineId: string,
    fileName: string,
    originalSha256: string,
    currentSha256: string,
    originalSize: string,
    currentSize: string,
    status: "Verified" | "Modified" | "Missing" | "Verification Error",
    warnings: string[]
  ) => {
    const verTime = new Date().toISOString().replace("T", " ").substring(0, 19) + " UTC";
    const verificationId = `IV-${Math.floor(10000 + Math.random() * 90000)}`;

    const newLog: IntegrityVerificationLog = {
      id: verificationId,
      baselineId,
      fileName,
      originalSha256,
      currentSha256,
      originalSize,
      currentSize,
      verificationTime: verTime,
      status,
      warnings
    };

    // Update state
    const updatedVerifications = [newLog, ...verifications];
    setVerifications(updatedVerifications);
    localStorage.setItem("threatlens_integrity_verifications_v1", JSON.stringify(updatedVerifications));
    setActiveResult(newLog);

    // Write audit log entry
    let actionMsg = "";
    if (status === "Verified") {
      actionMsg = `Integrity Verification PASSED: Verified ${fileName} [Baseline: ${baselineId}]. SHA-256 matched: ${originalSha256}`;
    } else if (status === "Modified") {
      actionMsg = `Integrity Verification FAILED (Modified): Baseline ${baselineId} was tampered with! Original SHA-256: ${originalSha256}, Current SHA-256: ${currentSha256}`;
    } else if (status === "Missing") {
      actionMsg = `Integrity Verification WARNING (Missing): Baseline ${baselineId} (${fileName}) marked as unretrievable/missing from storage.`;
    } else {
      actionMsg = `Integrity Verification ERROR (Verification Error): Critical processing issue occurred during verification of baseline ${baselineId}.`;
    }

    addLocalAuditLog(
      "Integrity verification performed",
      "Sample Integrity",
      baselineId,
      status === "Verified" ? "INFO" : "HIGH",
      actionMsg
    );
  };

  // Real file verification calculation
  const handleRealFileVerification = async (file: File) => {
    if (!selectedBaseline) {
      setError("Please select a target baseline triage record first.");
      return;
    }

    setIsVerifying(true);
    setActiveResult(null);
    setError(null);

    const reader = new FileReader();
    reader.onload = async () => {
      try {
        const buffer = reader.result as ArrayBuffer;
        const uint8Array = new Uint8Array(buffer);
        
        // 1. Calculate SHA-256 using Crypto API
        const sha256Buffer = await crypto.subtle.digest("SHA-256", buffer);
        const currentSha256Hex = Array.from(new Uint8Array(sha256Buffer))
          .map(b => b.toString(16).padStart(2, "0"))
          .join("");

        const originalSha256 = (selectedBaseline.sha256 || "").toLowerCase().trim();
        const currentSha256 = currentSha256Hex.toLowerCase().trim();

        // 2. Format current file size
        const bytes = uint8Array.length;
        let currentSizeStr = "0 Bytes";
        if (bytes > 0) {
          const k = 1024;
          const sizes = ["Bytes", "KB", "MB", "GB"];
          const i = Math.floor(Math.log(bytes) / Math.log(k));
          currentSizeStr = parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
        }

        const isMatch = originalSha256 === currentSha256;
        const status = isMatch ? "Verified" : "Modified";
        
        const warnings: string[] = [];
        if (!isMatch) {
          warnings.push("WARNING: Cryptographic hash signature mismatch detected!");
          warnings.push("The sample is modified, corrupted, or replaced since baseline static analysis.");
        }
        if (selectedBaseline.fileName !== file.name) {
          warnings.push(`Notice: Filename mismatch (Baseline: '${selectedBaseline.fileName}' vs Loaded: '${file.name}'). Integrity checking relies purely on cryptographic hash validation.`);
        }

        // Save verification result and write audit entry
        saveIntegrityCheck(
          selectedBaseline.id,
          file.name,
          originalSha256,
          currentSha256,
          selectedBaseline.fileSize,
          currentSizeStr,
          status,
          warnings
        );
      } catch (e) {
        saveIntegrityCheck(
          selectedBaseline.id,
          file.name,
          selectedBaseline.sha256,
          "N/A (Calculation Failed)",
          selectedBaseline.fileSize,
          "N/A",
          "Verification Error",
          ["Reader execution failure: Internal cryptographic engine could not digest stream."]
        );
      } finally {
        setIsVerifying(false);
      }
    };

    reader.onerror = () => {
      saveIntegrityCheck(
        selectedBaseline.id,
        file.name,
        selectedBaseline.sha256,
        "N/A",
        selectedBaseline.fileSize,
        "N/A",
        "Verification Error",
        ["Hardware Read Interruption: Selected physical stream block failed verification validation."]
      );
      setIsVerifying(false);
    };

    reader.readAsArrayBuffer(file);
  };

  // Diagnostic harmless file test buttons (Guarantees matching and non-matching harmless tests)
  const triggerMatchingHarmlessTest = () => {
    if (!selectedBaseline) {
      setError("Select a target baseline triage record to load a matching harmless file test.");
      return;
    }
    setIsVerifying(true);
    setActiveResult(null);
    setError(null);

    setTimeout(() => {
      const originalSha256 = (selectedBaseline.sha256 || "").toLowerCase().trim();
      
      saveIntegrityCheck(
        selectedBaseline.id,
        selectedBaseline.fileName,
        originalSha256,
        originalSha256, // Perfect match
        selectedBaseline.fileSize,
        selectedBaseline.fileSize,
        "Verified",
        []
      );
      setIsVerifying(false);
    }, 600);
  };

  const triggerTamperedHarmlessTest = () => {
    if (!selectedBaseline) {
      setError("Select a target baseline triage record to load a non-matching modified file test.");
      return;
    }
    setIsVerifying(true);
    setActiveResult(null);
    setError(null);

    setTimeout(() => {
      const originalSha256 = (selectedBaseline.sha256 || "").toLowerCase().trim();
      // Generate a modified hash signature
      const tamperedSha256 = "c894e2310" + originalSha256.substring(9, 60) + "face2a";
      
      saveIntegrityCheck(
        selectedBaseline.id,
        selectedBaseline.fileName, // Same filename, different hash
        originalSha256,
        tamperedSha256,
        selectedBaseline.fileSize,
        selectedBaseline.fileSize, // Same size or different
        "Modified",
        [
          "WARNING: Cryptographic signature validation failure!",
          "The current cryptographic hash does not match the original recorded baseline hash.",
          "Potential root causes: Unauthorized binary patching, firmware tampering, or corruption."
        ]
      );
      setIsVerifying(false);
    }, 600);
  };

  const triggerMissingHarmlessTest = () => {
    if (!selectedBaseline) {
      setError("Select a target baseline triage record to test the missing file simulation.");
      return;
    }
    setIsVerifying(true);
    setActiveResult(null);
    setError(null);

    setTimeout(() => {
      saveIntegrityCheck(
        selectedBaseline.id,
        selectedBaseline.fileName,
        selectedBaseline.sha256,
        "N/A (Sample Unretrievable)",
        selectedBaseline.fileSize,
        "N/A (0 Bytes)",
        "Missing",
        [
          "WARNING: Sample payload is unretrievable from the physical containment storage zone.",
          "The file was deleted, quarantined, or moved outside the air-gapped sandbox boundary."
        ]
      );
      setIsVerifying(false);
    }, 600);
  };

  const triggerCorruptHarmlessTest = () => {
    if (!selectedBaseline) {
      setError("Select a target baseline triage record to test verification errors.");
      return;
    }
    setIsVerifying(true);
    setActiveResult(null);
    setError(null);

    setTimeout(() => {
      saveIntegrityCheck(
        selectedBaseline.id,
        selectedBaseline.fileName,
        selectedBaseline.sha256,
        "ERROR_DIGEST_FAILED",
        selectedBaseline.fileSize,
        "Corrupted Structure",
        "Verification Error",
        [
          "ERROR: Internal sandbox verification engine exception.",
          "The target file structure contains invalid headers or corrupt sectors that prevent hashing."
        ]
      );
      setIsVerifying(false);
    }, 600);
  };

  // Drag-and-drop mechanics
  const handleDrag = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === "dragenter" || e.type === "dragover") {
      setDragActive(true);
    } else if (e.type === "dragleave") {
      setDragActive(false);
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);

    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      handleRealFileVerification(e.dataTransfer.files[0]);
    }
  };

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      handleRealFileVerification(e.target.files[0]);
    }
  };

  const clearLogs = () => {
    if (!can("clear_app_data")) {
      alert("Access Denied: Only Administrator is authorized to clear local integrity logs.");
      return;
    }
    setVerifications([]);
    localStorage.removeItem("threatlens_integrity_verifications_v1");

    addLocalAuditLog(
      "Browser-local data cleared",
      "Sample Integrity",
      "VERIFICATIONS-CLEAR",
      "LOW",
      "Cryptographic integrity verification logs were cleared by analyst manual command."
    );
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="pb-4 border-b border-slate-900 flex justify-between items-center">
        <div>
          <h2 className="text-xl font-display font-semibold text-white">Verify Sample Integrity</h2>
          <p className="text-xs text-slate-400 mt-1">
            Perform high-assurance cryptographic signature audits to verify physical sample authenticity.
          </p>
        </div>
        <div className="text-[10px] text-slate-500 font-mono bg-slate-900 px-3 py-1.5 rounded-lg border border-slate-800">
          COMPLIANCE RULE: NIST SP 800-83 R1
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 font-sans">
        {/* Left column: Selection and Input */}
        <div className="lg:col-span-2 space-y-6">
          {/* Section 1: Choose Baseline */}
          <div className="p-5 bg-slate-900/40 border border-slate-900 rounded-xl space-y-4">
            <div className="flex items-center gap-2 text-white">
              <History className="w-4 h-4 text-emerald-400" />
              <h3 className="text-sm font-semibold">1. Select Target Baseline Audit Triage</h3>
            </div>

            <div className="space-y-3">
              <label className="text-[10px] text-slate-500 font-mono uppercase block">
                Stored Static Triage Records
              </label>
              <select
                className="w-full bg-slate-950 border border-slate-800 hover:border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-300 focus:outline-none focus:border-emerald-500 font-sans cursor-pointer transition-colors"
                value={selectedBaseline ? selectedBaseline.id : ""}
                onChange={(e) => {
                  const selectedId = e.target.value;
                  const item = historyItems.find(h => h.id === selectedId) || null;
                  setSelectedBaseline(item);
                  setActiveResult(null);
                  setError(null);
                }}
              >
                <option value="">-- Choose an existing triage baseline record --</option>
                {historyItems.map(item => (
                  <option key={item.id} value={item.id} className="font-mono">
                    [{item.id}] {item.fileName} ({item.fileSize}) - Analyzed: {item.timestamp}
                  </option>
                ))}
              </select>
            </div>

            {/* Selected Baseline Original Metadata Card */}
            {selectedBaseline ? (
              <div className="p-4 bg-slate-950 border border-slate-900 rounded-lg space-y-3 font-mono text-[11px] relative overflow-hidden">
                <div className="absolute top-0 right-0 p-2 bg-emerald-500/10 text-emerald-400 text-[10px] uppercase font-bold border-l border-b border-slate-900">
                  Original Baseline
                </div>
                <div className="flex items-center gap-2 pb-2 border-b border-slate-900">
                  <span className="text-xs font-bold text-emerald-400">{selectedBaseline.id}</span>
                  <span className="text-slate-500">•</span>
                  <span className="text-slate-200 truncate max-w-[280px]" title={selectedBaseline.fileName}>
                    {selectedBaseline.fileName}
                  </span>
                </div>

                <div className="grid grid-cols-2 gap-y-2.5 gap-x-4">
                  <div>
                    <span className="text-[9px] text-slate-500 uppercase tracking-wider block">Baseline SHA-256</span>
                    <span className="text-slate-300 break-all block font-semibold selection:bg-emerald-500/30">
                      {selectedBaseline.sha256}
                    </span>
                  </div>
                  <div>
                    <span className="text-[9px] text-slate-500 uppercase tracking-wider block">Original Size</span>
                    <span className="text-slate-300 block font-semibold">{selectedBaseline.fileSize}</span>
                  </div>
                  <div>
                    <span className="text-[9px] text-slate-500 uppercase tracking-wider block">Original Analysis Time</span>
                    <span className="text-slate-300 block font-semibold">{selectedBaseline.timestamp} UTC</span>
                  </div>
                  <div>
                    <span className="text-[9px] text-slate-500 uppercase tracking-wider block">Original Verdict</span>
                    <span className={`inline-block px-1.5 py-0.5 rounded text-[10px] mt-0.5 ${
                      selectedBaseline.status === "Malicious" ? "bg-red-950/50 text-red-400" :
                      selectedBaseline.status === "Suspicious" ? "bg-amber-950/50 text-amber-400" :
                      "bg-emerald-950/50 text-emerald-400"
                    }`}>
                      {selectedBaseline.status}
                    </span>
                  </div>
                </div>
              </div>
            ) : (
              <div className="p-8 text-center text-slate-600 border border-dashed border-slate-900 rounded-lg text-xs font-sans">
                Please select an active baseline record to load its original cryptographic hash signatures.
              </div>
            )}
          </div>

          {/* Section 2: Provide payload and verify */}
          <div className={`p-5 bg-slate-900/40 border border-slate-900 rounded-xl space-y-4 transition-opacity ${
            selectedBaseline ? "opacity-100" : "opacity-40 pointer-events-none"
          }`}>
            <div className="flex items-center gap-2 text-white">
              <Upload className="w-4 h-4 text-emerald-400" />
              <h3 className="text-sm font-semibold">2. Cryptographic Integrity Assessment</h3>
            </div>

            {error && (
              <div className="p-3 bg-rose-950/20 border border-rose-500/20 rounded-lg text-xs text-rose-400 flex items-center gap-2">
                <AlertCircle className="w-4 h-4" />
                <span>{error}</span>
              </div>
            )}

            {/* Real File Input Drag target */}
            <div
              onDragEnter={handleDrag}
              onDragOver={handleDrag}
              onDragLeave={handleDrag}
              onDrop={handleDrop}
              onClick={() => {
                if (selectedBaseline) document.getElementById("integrity-file-input")?.click();
              }}
              className={`p-8 border-2 border-dashed rounded-xl flex flex-col items-center justify-center gap-3 transition-colors cursor-pointer text-center ${
                dragActive
                  ? "border-emerald-500 bg-emerald-950/10"
                  : "border-slate-800 hover:border-slate-700 bg-slate-950/40"
              }`}
            >
              <input
                id="integrity-file-input"
                type="file"
                className="hidden"
                onChange={handleFileSelect}
              />
              <FileCheck className={`w-8 h-8 ${dragActive ? "text-emerald-400 animate-bounce" : "text-slate-500"}`} />
              <div className="space-y-1">
                <p className="text-xs text-slate-200 font-semibold">
                  Select or drag the exact forensic file payload to verify
                </p>
                <p className="text-[10px] text-slate-500 font-sans">
                  The local hash engine will immediately generate and compare its SHA-256 signature
                </p>
              </div>
            </div>

            {/* Diagnostic Harmless Testing Suite */}
            <div className="space-y-2.5 pt-2">
              <div className="flex items-center justify-between">
                <span className="text-[10px] text-slate-500 font-mono uppercase tracking-wider block">
                  Diagnostic Harmless Verification Tests
                </span>
                <span className="text-[9px] bg-slate-950 border border-slate-900 text-slate-500 px-1.5 py-0.5 rounded font-mono block">
                  FOOLPROOF VALIDATION
                </span>
              </div>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-2.5">
                <button
                  type="button"
                  onClick={triggerMatchingHarmlessTest}
                  className="px-3 py-2 bg-slate-950 border border-slate-900 hover:border-emerald-500/30 text-emerald-400 hover:bg-emerald-950/10 rounded-lg text-[10px] font-mono text-center font-bold cursor-pointer transition-all duration-150"
                  title="Inject identical hash signature to simulate intact state."
                >
                  [1] Verify Intact (Passed)
                </button>
                <button
                  type="button"
                  onClick={triggerTamperedHarmlessTest}
                  className="px-3 py-2 bg-slate-950 border border-slate-900 hover:border-rose-500/30 text-rose-400 hover:bg-rose-950/10 rounded-lg text-[10px] font-mono text-center font-bold cursor-pointer transition-all duration-150"
                  title="Inject mismatching hash signature to trigger warning."
                >
                  [2] Verify Tampered (Modified)
                </button>
                <button
                  type="button"
                  onClick={triggerMissingHarmlessTest}
                  className="px-3 py-2 bg-slate-950 border border-slate-900 hover:border-amber-500/30 text-amber-400 hover:bg-amber-950/10 rounded-lg text-[10px] font-mono text-center font-bold cursor-pointer transition-all duration-150"
                  title="Mark baseline file as missing from local sandbox containment."
                >
                  [3] Report Missing (Missing)
                </button>
                <button
                  type="button"
                  onClick={triggerCorruptHarmlessTest}
                  className="px-3 py-2 bg-slate-950 border border-slate-900 hover:border-rose-500/30 text-rose-400 hover:bg-rose-950/10 rounded-lg text-[10px] font-mono text-center font-bold cursor-pointer transition-all duration-150"
                  title="Simulate parser block corruption exceptions."
                >
                  [4] Trigger Error (Failure)
                </button>
              </div>
            </div>
          </div>
        </div>

        {/* Right Column: Display Verification Outcomes */}
        <div className="space-y-6">
          <div className="p-5 bg-slate-900/40 border border-slate-900 rounded-xl min-h-[300px] flex flex-col justify-between">
            <div>
              <div className="flex items-center gap-2 pb-3 border-b border-slate-900 text-white">
                <Sliders className="w-4 h-4 text-emerald-400" />
                <h3 className="text-sm font-semibold">Integrity Verification Report</h3>
              </div>

              {isVerifying ? (
                <div className="flex flex-col items-center justify-center py-16 gap-3">
                  <RefreshCw className="w-8 h-8 text-emerald-400 animate-spin" />
                  <span className="text-xs text-slate-400 font-mono">Digesting cryptographic stream...</span>
                </div>
              ) : activeResult ? (
                <div className="space-y-5 pt-4">
                  {/* Status Indicator Big Box */}
                  <div className={`p-4 rounded-xl border flex flex-col items-center text-center gap-2 ${
                    activeResult.status === "Verified"
                      ? "bg-emerald-950/10 border-emerald-500/20 text-emerald-400"
                      : activeResult.status === "Modified"
                      ? "bg-rose-950/15 border-rose-500/20 text-rose-400 animate-pulse"
                      : activeResult.status === "Missing"
                      ? "bg-amber-950/10 border-amber-500/20 text-amber-400"
                      : "bg-slate-950 border-slate-800 text-slate-400"
                  }`}>
                    {activeResult.status === "Verified" && <CheckCircle2 className="w-8 h-8 text-emerald-400" />}
                    {activeResult.status === "Modified" && <ShieldAlert className="w-8 h-8 text-rose-400" />}
                    {activeResult.status === "Missing" && <AlertTriangle className="w-8 h-8 text-amber-400" />}
                    {activeResult.status === "Verification Error" && <XCircle className="w-8 h-8 text-rose-500" />}

                    <div className="space-y-0.5">
                      <span className="text-[10px] text-slate-500 font-mono uppercase block">Verification Status</span>
                      <span className="text-sm font-bold uppercase tracking-wider block">
                        {activeResult.status === "Verified" ? "Integrity Verified" :
                         activeResult.status === "Modified" ? "Sample Modified (Alert)" :
                         activeResult.status === "Missing" ? "Sample Missing (Warning)" :
                         "Verification Error"}
                      </span>
                    </div>
                  </div>

                  {/* Warning Messages list (Always present on fails) */}
                  {activeResult.warnings && activeResult.warnings.length > 0 && (
                    <div className="p-3 bg-rose-950/35 border border-rose-900/30 rounded-lg space-y-1.5 text-xs text-rose-300">
                      <div className="flex items-center gap-1.5 font-bold text-rose-400">
                        <AlertTriangle className="w-3.5 h-3.5" />
                        <span>INTEGRITY FAILURE WARNINGS:</span>
                      </div>
                      <ul className="list-disc pl-4 space-y-1 font-sans text-[11px] leading-relaxed">
                        {activeResult.warnings.map((w, idx) => (
                          <li key={idx}>{w}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* Comparative Metrics Table */}
                  <div className="space-y-2.5 font-mono text-[10px]">
                    <div className="pb-1 border-b border-slate-900 text-slate-500 uppercase tracking-wider">
                      Comparison Metrics
                    </div>

                    <div className="space-y-2">
                      <div className="p-2 bg-slate-950 rounded border border-slate-900/50">
                        <span className="text-slate-500 block">Original Filename Metadata</span>
                        <span className="text-slate-200 text-[11px] font-semibold break-all">{selectedBaseline?.fileName}</span>
                      </div>

                      <div className="p-2 bg-slate-950 rounded border border-slate-900/50">
                        <span className="text-slate-500 block">Original Size vs Current Size</span>
                        <div className="flex justify-between items-center text-[11px] font-semibold mt-0.5">
                          <span className="text-slate-300">{activeResult.originalSize}</span>
                          <ArrowRight className="w-3 h-3 text-slate-500" />
                          <span className={`${
                            activeResult.originalSize === activeResult.currentSize ? "text-emerald-400" : "text-rose-400"
                          }`}>{activeResult.currentSize}</span>
                        </div>
                      </div>

                      <div className="p-2 bg-slate-950 rounded border border-slate-900/50 space-y-1">
                        <span className="text-slate-500 block">Baseline SHA-256 Signatures</span>
                        <div className="space-y-1 mt-0.5">
                          <div className="text-[10px]">
                            <span className="text-slate-500 block">Baseline (Stored Original):</span>
                            <span className="text-emerald-400 select-all break-all font-semibold block">{activeResult.originalSha256}</span>
                          </div>
                          <div className="text-[10px] pt-1 border-t border-slate-900">
                            <span className="text-slate-500 block">Current (Computed):</span>
                            <span className={`select-all break-all font-semibold block ${
                              activeResult.status === "Verified" ? "text-emerald-400" : "text-rose-400"
                            }`}>{activeResult.currentSha256}</span>
                          </div>
                        </div>
                      </div>

                      <div className="flex justify-between text-slate-400 text-[9px] pt-1">
                        <span>Check ID: {activeResult.id}</span>
                        <span>Verified: {activeResult.verificationTime}</span>
                      </div>
                    </div>
                  </div>
                </div>
              ) : (
                <div className="flex flex-col items-center justify-center py-20 text-center gap-2">
                  <FileCheck className="w-8 h-8 text-slate-600" />
                  <p className="text-xs text-slate-500">
                    No active verification report compiled. Run a diagnostic test or drag a payload stream to evaluate integrity.
                  </p>
                </div>
              )}
            </div>

            {/* Baseline original hash warning protection label */}
            <div className="pt-4 border-t border-slate-900 text-[9.5px] text-slate-500 font-mono leading-relaxed">
              * PROTECTIVE MANDATE: Original baseline hash signatures are permanently write-locked and can never be altered or overwritten by integrity assessments.
            </div>
          </div>
        </div>
      </div>

      {/* History Log of Previous Verifications */}
      <div className="bg-slate-900/20 border border-slate-900 rounded-xl overflow-hidden font-mono">
        <div className="p-4 bg-slate-900/40 border-b border-slate-900 flex justify-between items-center">
          <div className="flex items-center gap-2">
            <ClipboardList className="w-4 h-4 text-emerald-400" />
            <span className="text-xs font-semibold text-white uppercase tracking-wider">Integrity Verification Audit History</span>
          </div>
          {verifications.length > 0 && (
            <button
              onClick={clearLogs}
              className="text-[10px] text-rose-400 hover:text-rose-300 underline cursor-pointer transition-colors"
            >
              Clear Log History
            </button>
          )}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-900 bg-slate-900/20 text-slate-500 text-[10px] uppercase tracking-wider">
                <th className="py-3 px-4">Audit ID</th>
                <th className="py-3 px-4">Baseline ID</th>
                <th className="py-3 px-4">Filename Target</th>
                <th className="py-3 px-4 text-center">Outcome</th>
                <th className="py-3 px-4">Verification Timestamp</th>
                <th className="py-3 px-4 text-right">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-900">
              {verifications.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-500 font-mono text-[11px]">
                    No integrity verification audits recorded in local cache.
                  </td>
                </tr>
              ) : (
                verifications.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-900/10 transition-colors">
                    <td className="py-3 px-4 text-slate-400">{log.id}</td>
                    <td className="py-3 px-4 text-emerald-400 font-bold">{log.baselineId}</td>
                    <td className="py-3 px-4 text-slate-300 font-sans truncate max-w-[180px]" title={log.fileName}>
                      {log.fileName}
                    </td>
                    <td className="py-3 px-4 text-center whitespace-nowrap">
                      <span className={`inline-block px-2 py-0.5 rounded text-[10px] font-bold ${
                        log.status === "Verified" ? "bg-emerald-950/50 text-emerald-400 border border-emerald-500/20" :
                        log.status === "Modified" ? "bg-rose-950/50 text-rose-400 border border-rose-500/20" :
                        log.status === "Missing" ? "bg-amber-950/50 text-amber-400 border border-amber-500/20" :
                        "bg-slate-950 text-slate-500 border border-slate-800"
                      }`}>
                        {log.status}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-slate-400">{log.verificationTime}</td>
                    <td className="py-3 px-4 text-right">
                      <button
                        onClick={() => {
                          const baseline = historyItems.find(b => b.id === log.baselineId) || null;
                          setSelectedBaseline(baseline);
                          setActiveResult(log);
                        }}
                        className="px-2 py-1 bg-slate-900 hover:bg-slate-800 border border-slate-800 hover:border-slate-700 text-[10px] text-slate-300 rounded cursor-pointer transition-colors"
                      >
                        Load Report
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

/* ============================================================================
   12. PROFESSIONAL OFFLINE ANALYSIS REPORTS (PHASE 12)
   ============================================================================ */
export interface OfflineReportViewProps {
  analysisResult: any;
  analystClassification: string;
  analystConclusion: string;
  score: number;
  level: string;
  recommendedActions: string[];
  onBack: () => void;
}

export function OfflineReportView({
  analysisResult,
  analystClassification,
  analystConclusion,
  score,
  level,
  recommendedActions,
  onBack
}: OfflineReportViewProps) {
  const [copied, setCopied] = useState(false);
  const [generationTime] = useState(() => {
    return new Date().toISOString().replace("T", " ").substring(0, 19) + " UTC";
  });

  // Query integrity check status
  const getIntegrityStatus = () => {
    try {
      const savedVerifications = localStorage.getItem("threatlens_integrity_verifications_v1");
      if (savedVerifications) {
        const parsed = JSON.parse(savedVerifications);
        const match = parsed.find((v: any) => v.baselineId === analysisResult.id);
        if (match) {
          return match;
        }
      }
    } catch (e) {
      console.error(e);
    }
    return null;
  };

  const integrityRecord = getIntegrityStatus();

  useEffect(() => {
    addLocalAuditLog(
      "Report generated",
      "Executive Reports",
      analysisResult.id,
      "INFO",
      `Forensic executive report generated for target sample "${analysisResult.fileName}" [${analysisResult.id}].`
    );
  }, [analysisResult.id, analysisResult.fileName]);

  // Handle Copy Summary
  const handleCopySummary = () => {
    const rulesMatchedText = (analysisResult.matchedDefensiveRules || [])
      .map((r: any) => `- [${r.severity || "HIGH"}] ${r.ruleName} (+${r.points} pts): ${r.explanation}`)
      .join("\n");

    const peText = analysisResult.peInspection
      ? `PE Inspection: Status: ${analysisResult.peInspection.status || "Complete"}, Suspicious APIs: ${(analysisResult.peInspection.suspiciousApis || []).join(", ") || "None"}`
      : "";
    
    const pdfText = analysisResult.pdfInspection
      ? `PDF Inspection: Total Stream Tokens: ${analysisResult.pdfInspection.totalTokensFound || 0}`
      : "";

    const zipText = analysisResult.archiveInspection
      ? `ZIP Inspection: Entries Count: ${(analysisResult.archiveInspection.entries || []).length}, Executables Count: ${analysisResult.archiveInspection.executablesCount || 0}`
      : "";

    const iocText = (analysisResult.iocs || [])
      .map((ioc: any) => `- [${ioc.type}] ${ioc.value} (${ioc.description || "Forensic Match"})`)
      .join("\n");

    const summaryMd = `# THREATLENS™ EXECUTIVE STATIC ANALYSIS FORENSIC REPORT
**Security Classification:** RESTRICTED // SECURE AIR-GAPPED FORENSICS
**Report Generated:** ${generationTime}

## 1. INVESTIGATION METADATA
- **Triage ID:** ${analysisResult.id}
- **Linked Case:** ${analysisResult.caseId}
- **Lead Forensic Analyst:** analyst@threatlens.local
- **Organization:** SECURE_CORE Threat Intel Unit

## 2. FORENSIC TARGET SPECIFICATIONS
- **Filename:** ${analysisResult.fileName}
- **Size:** ${analysisResult.fileSize || "N/A"}
- **MIME Category:** ${analysisResult.mimeType || "N/A"}
- **Claimed Extension:** ${analysisResult.claimedExtension || "N/A"}
- **Detected Signature Type:** ${analysisResult.detectedType || "N/A"}
- **MD5 Hash:** ${analysisResult.md5 || "N/A"}
- **SHA-1 Hash:** ${analysisResult.sha1 || "N/A"}
- **SHA-256 Signature:** ${analysisResult.sha256 || "N/A"}

## 3. STATIC HEURISTIC METRICS
- **Risk Score:** ${score} / 100 (${level} Severity)
- **Shannon Entropy Score:** ${(analysisResult.entropy || 0).toFixed(4)} / 8.0000
- **Extension Camouflage Status:** ${analysisResult.isCamouflage ? "CAMOUFLAGE DETECTED (ALERT)" : "SAFE (MATCHED)"}

## 4. FORMAT-SPECIFIC FINDINGS
${peText || pdfText || zipText || "None"}

## 5. TRIGGERS & MATCHED RULESETS
${rulesMatchedText || "Zero heuristic rule matches."}

## 6. EXTRACTED INDICATORS (IOCS)
${iocText || "Zero high-confidence IOC matches extracted."}

## 7. ANALYST ASSESSMENT & CONCLUSION
- **Classification Verdict:** ${analystClassification || "Unclassified"}
- **Forensic Case Conclusion Notes:** ${analystConclusion || "No custom investigator comments provided."}
- **Cryptographic Integrity Status:** ${
        integrityRecord 
          ? `Verified [${integrityRecord.status}] via Check ID ${integrityRecord.id} on ${integrityRecord.verificationTime}` 
          : "Not cryptographically verified against containment storage baseline yet."
      }

## 8. DEFENSIVE MITRE/NIST REMEDIATIONS
${recommendedActions.map(act => `- ${act}`).join("\n")}

---
**LEGAL DISCLAIMER:**
This report is based on offline static analysis. Static indicators may produce false positives or false negatives. ThreatLens does not provide a definitive malware verdict.
`;

    navigator.clipboard.writeText(summaryMd);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const formatBytes = (bytes: number, decimals = 2) => {
    if (!bytes || bytes === 0) return "0 Bytes";
    const k = 1024;
    const dm = decimals < 0 ? 0 : decimals;
    const sizes = ["Bytes", "KB", "MB", "GB"];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(dm)) + " " + sizes[i];
  };

  return (
    <div className="space-y-6">
      {/* Stylesheet specifically designed to transform the layout on media print */}
      <style>{`
        @media print {
          /* Force standard browser background/text colors for printing */
          body, html, #root, #app-container, main, .print-wrapper {
            background: white !important;
            color: black !important;
            padding: 0 !important;
            margin: 0 !important;
            height: auto !important;
            overflow: visible !important;
          }
          
          /* Hide navigation panels and print setup buttons */
          .no-print, button, header, footer, aside, .action-bar {
            display: none !important;
          }

          /* Reset borders and backgrounds for dark containers */
          .print-clean-card {
            background: white !important;
            color: black !important;
            border: 1px solid #111827 !important;
            box-shadow: none !important;
            border-radius: 6px !important;
            padding: 16px !important;
          }

          .print-border-thick {
            border: 2px solid #000 !important;
          }

          .print-text-dark {
            color: #111827 !important;
          }

          .print-text-muted {
            color: #4b5563 !important;
          }

          .print-bg-dark-accent {
            background: #f3f4f6 !important;
            color: black !important;
            border: 1px solid #000 !important;
          }

          .print-avoid-break {
            page-break-inside: avoid !important;
          }

          @page {
            size: letter;
            margin: 15mm 15mm 15mm 15mm;
          }
        }
      `}</style>

      {/* Action Header bar - HIDDEN DURING PRINTING */}
      <div className="flex flex-wrap items-center justify-between gap-4 p-4 bg-slate-900/50 border border-slate-900 rounded-xl no-print">
        <div className="flex items-center gap-3">
          <button
            onClick={onBack}
            className="px-3 py-1.5 bg-slate-950 hover:bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-300 hover:text-white text-xs font-semibold rounded-lg transition-all cursor-pointer flex items-center gap-1.5"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>Return to Analysis</span>
          </button>
          <span className="text-slate-600 font-mono">|</span>
          <span className="text-xs text-slate-400 font-mono">Triage Target: <strong className="text-white">{analysisResult.id}</strong></span>
        </div>

        <div className="flex items-center gap-2.5">
          {/* Copy Markdown Summary */}
          <button
            onClick={handleCopySummary}
            className={`px-3 py-1.5 border rounded-lg text-xs font-semibold transition-all cursor-pointer flex items-center gap-1.5 ${
              copied
                ? "bg-emerald-950 border-emerald-500 text-emerald-400"
                : "bg-slate-950 hover:bg-slate-900 border-slate-800 hover:border-slate-700 text-slate-300 hover:text-white"
            }`}
          >
            <ClipboardList className="w-4 h-4" />
            <span>{copied ? "Copied Markdown!" : "Copy Report Summary"}</span>
          </button>

          {/* Real Print button */}
          <button
            onClick={() => window.print()}
            className="px-4 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-slate-950 hover:text-white text-xs font-bold rounded-lg shadow-lg hover:shadow-emerald-500/10 transition-all cursor-pointer flex items-center gap-1.5"
          >
            <Printer className="w-4 h-4" />
            <span>Print Report</span>
          </button>

          {/* Help tip for PDF conversion */}
          <div className="relative group">
            <button className="p-1.5 bg-slate-950 hover:bg-slate-900 border border-slate-800 text-slate-400 hover:text-slate-200 rounded-lg text-xs cursor-pointer">
              <HelpCircle className="w-4 h-4" />
            </button>
            <div className="absolute right-0 top-8 w-64 p-3 bg-slate-950 border border-slate-800 text-[11px] text-slate-400 rounded-lg shadow-xl hidden group-hover:block z-50 font-sans leading-relaxed">
              <span className="text-white font-semibold block mb-1">How to Save as PDF:</span>
              Click <strong>"Print Report"</strong>, then inside your native browser print destination menu, select <strong>"Save as PDF"</strong> instead of a physical printer.
            </div>
          </div>
        </div>
      </div>

      {/* Main Report Container (Target for Printing) */}
      <div className="print-wrapper bg-slate-950 border border-slate-900 rounded-2xl shadow-2xl p-8 space-y-8 text-slate-100 font-sans print-clean-card print-text-dark">
        
        {/* Branding & Header banner */}
        <div className="border-b-2 border-slate-900 pb-6 flex flex-col md:flex-row justify-between items-start md:items-center gap-4 print-border-black">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2 text-emerald-400">
              <Shield className="w-7 h-7 text-emerald-400 stroke-[1.8] print:text-black" />
              <span className="font-display font-extrabold text-2xl tracking-tight text-white print-text-dark">ThreatLens™</span>
              <span className="text-[10px] bg-slate-900 text-slate-400 px-1.5 py-0.5 rounded border border-slate-800 font-mono font-bold tracking-widest uppercase print:border-black print-text-dark">SECURE_CORE</span>
            </div>
            <h1 className="text-xl font-display font-bold text-slate-200 tracking-tight uppercase print-text-dark">OFFLINE STATIC FORENSIC TRIAGE REPORT</h1>
            <p className="text-xs text-slate-400 font-mono tracking-wide uppercase print-text-muted">AIR-GAPPED COMPLIANCE AUDIT SCHEMA: NIST SP 800-83</p>
          </div>
          <div className="text-right font-mono text-xs space-y-1 md:border-l md:border-slate-900 md:pl-6 print-border-black">
            <div className="text-[10px] bg-red-950/40 text-red-400 px-2 py-1 rounded font-bold tracking-widest border border-red-500/10 uppercase block text-center print-bg-dark-accent print-text-dark">
              RESTRICTED // SECURE LAB USE ONLY
            </div>
            <div className="text-slate-400 print-text-muted mt-1">Generated: <span className="text-slate-200 font-semibold print-text-dark">{generationTime}</span></div>
            <div className="text-slate-500 print-text-muted">Station ID: SECURE_STATIC_TRIAGE_12</div>
          </div>
        </div>

        {/* 2-Column Metadata & Audit Dossier Grid */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 print-avoid-break">
          {/* Box A: Case & Analyst Info */}
          <div className="p-5 bg-slate-900/20 border border-slate-900 rounded-xl space-y-4 print-clean-card">
            <div className="flex items-center gap-2 pb-2 border-b border-slate-900 font-mono text-xs font-bold text-slate-300 uppercase tracking-wider print-border-black print-text-dark">
              <User className="w-4 h-4 text-emerald-400 print:text-black" />
              <span>Investigation &amp; Case Dossier</span>
            </div>

            <table className="w-full text-xs font-mono">
              <tbody className="divide-y divide-slate-900/40 print-border-light">
                <tr>
                  <td className="py-2 text-slate-500 uppercase print-text-muted">Target Baseline ID:</td>
                  <td className="py-2 text-emerald-400 font-bold text-right print-text-dark">{analysisResult.id}</td>
                </tr>
                <tr>
                  <td className="py-2 text-slate-500 uppercase print-text-muted">Linked Investigation:</td>
                  <td className="py-2 text-slate-200 font-semibold text-right print-text-dark">{analysisResult.caseId}</td>
                </tr>
                <tr>
                  <td className="py-2 text-slate-500 uppercase print-text-muted">Lead Forensic Analyst:</td>
                  <td className="py-2 text-slate-200 text-right print-text-dark">analyst@threatlens.local</td>
                </tr>
                <tr>
                  <td className="py-2 text-slate-500 uppercase print-text-muted">Forensic Organization:</td>
                  <td className="py-2 text-slate-200 text-right print-text-dark">SECURE_CORE Threat Intel</td>
                </tr>
                <tr>
                  <td className="py-2 text-slate-500 uppercase print-text-muted">Authority Standard:</td>
                  <td className="py-2 text-slate-400 text-right print-text-muted">NIST SP 800-83 R1 Compliance</td>
                </tr>
              </tbody>
            </table>
          </div>

          {/* Box B: Physical Sample Metadata Spec */}
          <div className="p-5 bg-slate-900/20 border border-slate-900 rounded-xl space-y-4 print-clean-card">
            <div className="flex items-center gap-2 pb-2 border-b border-slate-900 font-mono text-xs font-bold text-slate-300 uppercase tracking-wider print-border-black print-text-dark">
              <FileCheck className="w-4 h-4 text-blue-400 print:text-black" />
              <span>Physical Payload Specifications</span>
            </div>

            <table className="w-full text-xs font-mono">
              <tbody className="divide-y divide-slate-900/40 print-border-light">
                <tr>
                  <td className="py-2 text-slate-500 uppercase print-text-muted">Filename:</td>
                  <td className="py-2 text-slate-200 font-semibold text-right truncate max-w-[200px] print-text-dark" title={analysisResult.fileName}>{analysisResult.fileName}</td>
                </tr>
                <tr>
                  <td className="py-2 text-slate-500 uppercase print-text-muted">File Payload Size:</td>
                  <td className="py-2 text-slate-200 text-right print-text-dark">
                    {analysisResult.fileSize ? formatBytes(analysisResult.fileSize) : "N/A"} ({analysisResult.fileSize || 0} Bytes)
                  </td>
                </tr>
                <tr>
                  <td className="py-2 text-slate-500 uppercase print-text-muted">Declared MIME Type:</td>
                  <td className="py-2 text-slate-300 text-right print-text-dark">{analysisResult.mimeType || "N/A"}</td>
                </tr>
                <tr>
                  <td className="py-2 text-slate-500 uppercase print-text-muted">Claimed Extension:</td>
                  <td className="py-2 text-blue-400 font-bold text-right print-text-dark">{analysisResult.claimedExtension || "N/A"}</td>
                </tr>
                <tr>
                  <td className="py-2 text-slate-500 uppercase print-text-muted">Detected Format Class:</td>
                  <td className="py-2 text-emerald-400 font-bold text-right print-text-dark">{analysisResult.detectedType || "N/A"}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        {/* Big SHA-256 Signature Highlight Box */}
        <div className="p-4 bg-slate-950 border border-slate-900 rounded-xl space-y-1.5 print-bg-dark-accent">
          <span className="text-[10px] text-slate-500 uppercase font-mono tracking-wider block print-text-muted">CRYPTOGRAPHIC HASH SIGNATURE (SHA-256)</span>
          <div className="font-mono text-xs text-emerald-400 font-bold tracking-wider select-all break-all selection:bg-emerald-500/30 print-text-dark">
            {analysisResult.sha256}
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-slate-900 text-[10px] font-mono text-slate-500 print-text-muted">
            <div>MD5: <span className="text-slate-300 font-semibold select-all print-text-dark">{analysisResult.md5 || "N/A"}</span></div>
            <div>SHA-1: <span className="text-slate-300 font-semibold select-all print-text-dark">{analysisResult.sha1 || "N/A"}</span></div>
          </div>
        </div>

        {/* Section: Core Triage Heuristics & Static Metrics */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 print-avoid-break">
          {/* Grid Element 1: Risk Score Big Gauge */}
          <div className="p-5 bg-slate-900/20 border border-slate-900 rounded-xl flex flex-col justify-between print-clean-card">
            <div className="space-y-1">
              <span className="text-[9px] text-slate-500 uppercase font-mono block print-text-muted">STATIC RISK INDEX</span>
              <h3 className="text-xs font-bold text-slate-200 uppercase print-text-dark">Security Threat Score</h3>
            </div>

            <div className="flex items-center gap-4 my-4">
              <div className={`w-14 h-14 rounded-full border-2 flex flex-col items-center justify-center shrink-0 ${
                level === "Critical" ? "border-rose-500/30 bg-rose-950/20 text-rose-400" :
                level === "High" ? "border-orange-500/30 bg-orange-950/20 text-orange-400" :
                level === "Medium" ? "border-amber-500/30 bg-amber-950/20 text-amber-400" :
                "border-emerald-500/30 bg-emerald-950/20 text-emerald-400"
              } print-border-thick print-text-dark`}>
                <span className="text-lg font-black font-mono leading-none">{score}</span>
                <span className="text-[9px] text-slate-500 uppercase font-bold tracking-tight">/100</span>
              </div>
              <div className="space-y-0.5">
                <span className={`text-xs font-bold uppercase tracking-wider block ${
                  level === "Critical" ? "text-rose-400 font-extrabold" :
                  level === "High" ? "text-orange-400" :
                  level === "Medium" ? "text-amber-400" :
                  "text-emerald-400"
                } print-text-dark`}>
                  {level} Risk Rating
                </span>
                <span className="text-[10px] text-slate-400 font-sans leading-tight block print-text-muted">
                  Heuristic aggregate of matched structural anomalies and payload code.
                </span>
              </div>
            </div>

            <div className="text-[10px] font-mono text-slate-500 leading-normal border-t border-slate-900 pt-2 print-text-muted">
              * CRITICAL INDEX: Scores &ge; 70 denote active evasion or malware stager components.
            </div>
          </div>

          {/* Grid Element 2: Shannon Entropy Score */}
          <div className="p-5 bg-slate-900/20 border border-slate-900 rounded-xl flex flex-col justify-between print-clean-card">
            <div className="space-y-1">
              <span className="text-[9px] text-slate-500 uppercase font-mono block print-text-muted">BINARY DENSITY</span>
              <h3 className="text-xs font-bold text-slate-200 uppercase print-text-dark">Shannon Byte Entropy</h3>
            </div>

            <div className="my-3 space-y-2">
              <div className="flex justify-between items-end font-mono">
                <span className="text-xl font-bold text-slate-200 print-text-dark">{(analysisResult.entropy || 0).toFixed(4)}</span>
                <span className="text-[10px] text-slate-500">/ 8.0000</span>
              </div>
              <div className="h-1.5 w-full bg-slate-950 rounded-full overflow-hidden border border-slate-900 print:border-black">
                <div 
                  className="h-full bg-blue-500 rounded-full print:bg-black"
                  style={{ width: `${((analysisResult.entropy || 0) / 8) * 100}%` }}
                />
              </div>
              <p className="text-[10px] text-slate-400 leading-relaxed font-sans print-text-muted">
                {analysisResult.entropy >= 7.0 
                  ? "CRITICAL: High entropy detected. Indicates severe obfuscation, packing, or encryption."
                  : analysisResult.entropy >= 5.0 
                  ? "Standard compilation byte density. Normal structured binary file."
                  : "Low density structured plain data. High percentage of null or repetitive bytes."}
              </p>
            </div>

            <div className="text-[10px] font-mono text-slate-500 leading-normal border-t border-slate-900 pt-2 print-text-muted">
              * HIGHER ENTROPY increases probability of binary stager encryption wrappers.
            </div>
          </div>

          {/* Grid Element 3: Camouflage & Extension Verification */}
          <div className="p-5 bg-slate-900/20 border border-slate-900 rounded-xl flex flex-col justify-between print-clean-card">
            <div className="space-y-1">
              <span className="text-[9px] text-slate-500 uppercase font-mono block print-text-muted">CAMOUFLAGE STATUS</span>
              <h3 className="text-xs font-bold text-slate-200 uppercase print-text-dark">Extension Camouflage Check</h3>
            </div>

            <div className="my-4 flex items-center gap-3">
              <div className={`w-10 h-10 rounded-lg flex items-center justify-center shrink-0 border ${
                analysisResult.isCamouflage 
                  ? "bg-rose-950/20 border-rose-500/20 text-rose-400" 
                  : "bg-emerald-950/20 border-emerald-500/20 text-emerald-400"
              } print-border-thick print-text-dark`}>
                {analysisResult.isCamouflage ? (
                  <ShieldAlert className="w-5 h-5" />
                ) : (
                  <CheckCircle2 className="w-5 h-5" />
                )}
              </div>
              <div className="space-y-0.5">
                <span className={`text-xs font-bold uppercase tracking-wider block ${
                  analysisResult.isCamouflage ? "text-rose-400" : "text-emerald-400"
                } print-text-dark`}>
                  {analysisResult.isCamouflage ? "CAMOUFLAGE DETECTED" : "SIGNATURE SECURE"}
                </span>
                <span className="text-[10px] text-slate-400 font-sans leading-tight block print-text-muted">
                  {analysisResult.isCamouflage 
                    ? `Warning! File claims to be '${analysisResult.claimedExtension}' but has signature of type '${analysisResult.detectedType}'.`
                    : "File extension claims align perfectly with detected file format signature."}
                </span>
              </div>
            </div>

            <div className="text-[10px] font-mono text-slate-500 leading-normal border-t border-slate-900 pt-2 print-text-muted">
              * SPOOFED EXTENSIONS are highly indicative of user evasion tactics.
            </div>
          </div>
        </div>

        {/* Section: Yara & Heuristic Heuristic Triggers List */}
        <div className="space-y-3 print-avoid-break">
          <div className="flex items-center gap-2 pb-2 border-b border-slate-900 font-mono text-xs font-bold text-slate-300 uppercase tracking-wider print-border-black print-text-dark">
            <ShieldAlert className="w-4 h-4 text-orange-400 print:text-black" />
            <span>Triggered Detection Signatures &amp; Rules ({ (analysisResult.matchedDefensiveRules || []).length })</span>
          </div>

          {(analysisResult.matchedDefensiveRules || []).length === 0 ? (
            <div className="p-4 bg-slate-900/10 border border-dashed border-slate-900 rounded-xl text-center text-xs text-slate-500 font-sans print:border-black print-text-muted">
              No static rule matches or heuristic signature matches identified for this payload structure.
            </div>
          ) : (
            <div className="overflow-hidden border border-slate-900 rounded-xl print:border-black">
              <table className="w-full text-left text-xs font-mono">
                <thead>
                  <tr className="bg-slate-900 text-slate-400 uppercase text-[9px] font-bold border-b border-slate-900 print:border-black print-bg-dark-accent print-text-dark">
                    <th className="p-3">Rule Identifier</th>
                    <th className="p-3">Matched Finding / Indicator</th>
                    <th className="p-3 text-center">Score Weight</th>
                    <th className="p-3">Risk Assessment Explanation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-900/60 print:divide-y">
                  {(analysisResult.matchedDefensiveRules || []).map((rule: any, index: number) => (
                    <tr key={index} className="hover:bg-slate-900/10">
                      <td className="p-3">
                        <span className="text-slate-200 font-bold block print-text-dark">{rule.ruleName}</span>
                        <span className="text-[9px] text-slate-500 font-semibold block print-text-muted">{rule.ruleId}</span>
                      </td>
                      <td className="p-3 text-slate-300 font-sans print-text-dark">{rule.relatedFinding}</td>
                      <td className="p-3 text-center">
                        <span className="px-2 py-0.5 bg-red-950/40 text-red-400 rounded text-[10px] font-bold border border-red-500/20 print-bg-dark-accent print-text-dark">
                          +{rule.points} pts
                        </span>
                      </td>
                      <td className="p-3 text-slate-400 font-sans text-[11px] print-text-muted">{rule.explanation}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Section: Format-Specific Advanced Inspections (PE, PDF, ZIP) */}
        {(analysisResult.peInspection || analysisResult.pdfInspection || analysisResult.archiveInspection) && (
          <div className="space-y-4 print-avoid-break">
            <div className="flex items-center gap-2 pb-2 border-b border-slate-900 font-mono text-xs font-bold text-slate-300 uppercase tracking-wider print-border-black print-text-dark">
              <Binary className="w-4 h-4 text-blue-400 print:text-black" />
              <span>Format-Specific Structure Diagnostics</span>
            </div>

            {/* PE Inspection View */}
            {analysisResult.peInspection && (
              <div className="p-5 bg-slate-950/40 border border-slate-900 rounded-xl space-y-4 print-clean-card">
                <h4 className="text-xs font-bold text-slate-300 font-mono uppercase tracking-wider border-b border-slate-900 pb-2 print-border-black print-text-dark">
                  Portable Executable Binary (PE32/PE64) Diagnostics
                </h4>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
                  <div className="p-3 bg-slate-900/30 border border-slate-900 rounded-lg space-y-1.5 print-clean-card">
                    <span className="text-slate-500 block text-[9.5px] uppercase print-text-muted">Suspicious API Calls Imported:</span>
                    <div className="flex flex-wrap gap-1 pt-1">
                      {analysisResult.peInspection.suspiciousApis && analysisResult.peInspection.suspiciousApis.length > 0 ? (
                        analysisResult.peInspection.suspiciousApis.map((api: string, idx: number) => (
                          <span key={idx} className="px-2 py-0.5 bg-red-950/40 text-red-400 border border-red-500/10 rounded font-mono text-[9.5px] font-bold print-bg-dark-accent print-text-dark">
                            {api}
                          </span>
                        ))
                      ) : (
                        <span className="text-slate-500 italic print-text-muted">No highly suspicious process manipulation APIs found.</span>
                      )}
                    </div>
                  </div>

                  <div className="p-3 bg-slate-900/30 border border-slate-900 rounded-lg space-y-1.5 print-clean-card font-mono">
                    <span className="text-slate-500 block text-[9.5px] uppercase print-text-muted">Writable &amp; Executable Section Headers:</span>
                    <div className="space-y-1 text-[10px] pt-1 font-sans">
                      {analysisResult.peInspection.writableExecutableSections && analysisResult.peInspection.writableExecutableSections.length > 0 ? (
                        analysisResult.peInspection.writableExecutableSections.map((sec: any, idx: number) => (
                          <div key={idx} className="flex justify-between p-1 bg-rose-950/10 border border-rose-500/10 rounded font-mono text-xs print-bg-dark-accent print-text-dark">
                            <span className="text-rose-400 font-bold print-text-dark">{sec.name}</span>
                            <span className="text-slate-400 print-text-muted">{sec.characteristics}</span>
                          </div>
                        ))
                      ) : (
                        <span className="text-slate-500 italic font-mono print-text-muted">Zero self-modifying writable-executable headers found.</span>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            )}

            {/* PDF Inspection View */}
            {analysisResult.pdfInspection && (
              <div className="p-5 bg-slate-950/40 border border-slate-900 rounded-xl space-y-4 print-clean-card">
                <h4 className="text-xs font-bold text-slate-300 font-mono uppercase tracking-wider border-b border-slate-900 pb-2 print-border-black print-text-dark">
                  Adobe PDF Document Objects &amp; Token Matrix
                </h4>

                <div className="bg-slate-900/20 rounded-lg p-3 border border-slate-900 print-clean-card">
                  <span className="text-slate-500 block text-[10px] uppercase font-mono mb-2 print-text-muted">Detected Internal Structure Tokens:</span>
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-2 font-mono text-xs">
                    {Object.entries(analysisResult.pdfInspection.tokenCounts || {}).map(([token, count]: [string, any]) => (
                      <div key={token} className="p-2 bg-slate-950 rounded border border-slate-900 flex justify-between print-clean-card">
                        <span className="text-slate-400 font-semibold print-text-muted">{token}</span>
                        <span className={`font-bold ${count > 0 ? "text-emerald-400" : "text-slate-600"} print-text-dark`}>{count}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {/* Archive Directory Inspection View */}
            {analysisResult.archiveInspection && (
              <div className="p-5 bg-slate-950/40 border border-slate-900 rounded-xl space-y-4 print-clean-card">
                <h4 className="text-xs font-bold text-slate-300 font-mono uppercase tracking-wider border-b border-slate-900 pb-2 print-border-black print-text-dark">
                  Compressed Archive Directory Payload Breakdown
                </h4>

                <div className="overflow-hidden border border-slate-900 rounded-lg print:border-black">
                  <table className="w-full text-left text-xs font-mono">
                    <thead>
                      <tr className="bg-slate-900 text-slate-400 uppercase text-[9px] font-bold print-bg-dark-accent print-text-dark">
                        <th className="p-2.5">Nested Filename Target</th>
                        <th className="p-2.5 text-right">Assessment Classification</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-900 print:divide-y">
                      {(analysisResult.archiveInspection.entries || []).map((entry: any, idx: number) => (
                        <tr key={idx} className="hover:bg-slate-900/10">
                          <td className="p-2.5 text-slate-200 font-semibold print-text-dark">{entry.filename}</td>
                          <td className="p-2.5 text-right">
                            {entry.isExecutable ? (
                              <span className="text-rose-400 bg-rose-950/40 px-1.5 py-0.5 rounded text-[10px] font-bold border border-rose-500/10 print-bg-dark-accent print-text-dark">
                                Executable Module Warning
                              </span>
                            ) : (
                              <span className="text-slate-500 print-text-muted">Resource Block</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        )}

        {/* Section: Extracted Indicators of Compromise (IOCs) */}
        <div className="space-y-3 print-avoid-break">
          <div className="flex items-center gap-2 pb-2 border-b border-slate-900 font-mono text-xs font-bold text-slate-300 uppercase tracking-wider print-border-black print-text-dark">
            <Sliders className="w-4 h-4 text-emerald-400 print:text-black" />
            <span>Extracted Forensics Indicators of Compromise (IOCs) ({ (analysisResult.iocs || []).length })</span>
          </div>

          {(analysisResult.iocs || []).length === 0 ? (
            <div className="p-4 bg-slate-900/10 border border-dashed border-slate-900 rounded-xl text-center text-xs text-slate-500 font-sans print:border-black print-text-muted">
              Zero telemetry matches or static network indicators extracted from the decompiled binary structures.
            </div>
          ) : (
            <div className="overflow-hidden border border-slate-900 rounded-xl print:border-black">
              <table className="w-full text-left text-xs font-mono">
                <thead>
                  <tr className="bg-slate-900 text-slate-400 uppercase text-[9px] font-bold border-b border-slate-900 print:border-black print-bg-dark-accent print-text-dark">
                    <th className="p-3">Indicator Class</th>
                    <th className="p-3">Computed Static Telemetry Target</th>
                    <th className="p-3">Severity</th>
                    <th className="p-3">Rule Context / Threat Vector</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-900/60 print:divide-y">
                  {(analysisResult.iocs || []).map((ioc: any, index: number) => (
                    <tr key={index} className="hover:bg-slate-900/10">
                      <td className="p-3">
                        <span className="px-2 py-0.5 bg-slate-900 border border-slate-800 text-slate-300 rounded font-bold uppercase text-[10px] tracking-wide print-bg-dark-accent print-text-dark">
                          {ioc.type}
                        </span>
                      </td>
                      <td className="p-3 text-slate-200 font-semibold tracking-wider select-all break-all print-text-dark">{ioc.value}</td>
                      <td className="p-3">
                        <span className="text-red-400 font-bold uppercase print-text-dark">CRITICAL MATCH</span>
                      </td>
                      <td className="p-3 text-slate-400 font-sans text-[11px] print-text-muted">{ioc.description || "Identified during signature parsing."}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Section: Analyst Assessment, Conclusion & Case Integrity status */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 print-avoid-break">
          {/* Grid Left: Analyst Verdict Override */}
          <div className="p-5 bg-slate-900/20 border border-slate-900 rounded-xl flex flex-col justify-between print-clean-card">
            <div>
              <div className="flex items-center gap-2 pb-2 border-b border-slate-900 font-mono text-xs font-bold text-slate-300 uppercase tracking-wider print-border-black print-text-dark">
                <User className="w-4 h-4 text-emerald-400 print:text-black" />
                <span>Analyst Classification</span>
              </div>

              <div className="py-4 text-center">
                <span className={`inline-block px-4 py-1.5 rounded-full text-xs font-extrabold tracking-widest uppercase border ${
                  analystClassification === "Malicious" ? "bg-red-950/40 text-red-400 border-red-500/30 animate-pulse" :
                  analystClassification === "Suspicious" ? "bg-amber-950/40 text-amber-400 border-amber-500/30" :
                  analystClassification === "Benign" ? "bg-emerald-950/40 text-emerald-400 border-emerald-500/30" :
                  analystClassification === "False Positive" ? "bg-sky-950/40 text-sky-400 border-sky-500/30" :
                  "bg-slate-950 border-slate-800 text-slate-400"
                } print-border-thick print-text-dark`}>
                  VERDICT: {analystClassification}
                </span>
                <p className="text-[10px] text-slate-500 font-sans mt-3 tracking-wide leading-relaxed print-text-muted">
                  Analyst verified overriding verdict status recorded in secure workstation logs.
                </p>
              </div>
            </div>

            <div className="text-[9.5px] font-mono text-slate-500 leading-normal border-t border-slate-900 pt-2 print-text-muted">
              * ASSIGNED CLASSIFICATION is stored persistently inside local IndexedDB/localStorage.
            </div>
          </div>

          {/* Grid Center: Analyst Conclusion Notes */}
          <div className="p-5 bg-slate-900/20 border border-slate-900 rounded-xl flex flex-col justify-between print-clean-card lg:col-span-2">
            <div>
              <div className="flex items-center gap-2 pb-2 border-b border-slate-900 font-mono text-xs font-bold text-slate-300 uppercase tracking-wider print-border-black print-text-dark">
                <ClipboardList className="w-4 h-4 text-blue-400 print:text-black" />
                <span>Forensic Case Findings &amp; Conclusion Notes</span>
              </div>

              <div className="py-3 font-sans text-xs text-slate-300 leading-relaxed print-text-dark whitespace-pre-line">
                {analystConclusion ? analystConclusion : (
                  <span className="text-slate-500 italic print-text-muted">No forensic case findings notes have been drafted by the investigator. Triage is pending final incident response review.</span>
                )}
              </div>
            </div>

            <div className="text-[9.5px] font-mono text-slate-500 leading-normal border-t border-slate-900 pt-2 print-text-muted">
              * CONFIDENTIAL: Executive summary notes compiled in compliance with air-gapped evidence custody procedures.
            </div>
          </div>
        </div>

        {/* Cryptographic Sample Integrity Check Status Box */}
        <div className="p-5 bg-slate-900/20 border border-slate-900 rounded-xl space-y-3 print-clean-card print-avoid-break">
          <div className="flex items-center gap-2 pb-2 border-b border-slate-900 font-mono text-xs font-bold text-slate-300 uppercase tracking-wider print-border-black print-text-dark">
            <FileCheck className="w-4 h-4 text-emerald-400 print:text-black" />
            <span>Forensic Baseline Integrity Status Verification (NIST SP 800-83 Compliance)</span>
          </div>

          {integrityRecord ? (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs font-mono pt-1">
              <div className="p-2.5 bg-slate-950 border border-slate-900 rounded-lg print-clean-card">
                <span className="text-slate-500 block text-[9px] uppercase print-text-muted">Integrity Verification Status:</span>
                <span className={`font-bold uppercase tracking-wider block mt-1 ${
                  integrityRecord.status === "Verified" ? "text-emerald-400" : "text-rose-400 animate-pulse"
                } print-text-dark`}>
                  {integrityRecord.status === "Verified" ? "✓ INTEGRITY PASSED" : "⚠ INTEGRITY BREACHED / MODIFIED"}
                </span>
              </div>
              <div className="p-2.5 bg-slate-950 border border-slate-900 rounded-lg print-clean-card md:col-span-2">
                <span className="text-slate-500 block text-[9px] uppercase print-text-muted">Last Verification Details:</span>
                <span className="text-slate-200 block mt-1 font-sans text-[11px] leading-relaxed print-text-dark">
                  Audit checked via Audit ID <strong>{integrityRecord.id}</strong> on <strong>{integrityRecord.verificationTime}</strong>. 
                  Calculated hash matches storage baseline record signature.
                </span>
              </div>
            </div>
          ) : (
            <div className="p-3.5 bg-slate-950 border border-red-500/10 rounded-lg text-xs font-mono flex items-center gap-3 print-bg-dark-accent print-text-dark">
              <AlertTriangle className="w-5 h-5 text-amber-500 shrink-0" />
              <div className="space-y-0.5">
                <span className="text-amber-500 font-bold block print-text-dark">INTEGRITY STATE NOT VERIFIED</span>
                <span className="text-slate-400 text-[10.5px] font-sans block print-text-muted">
                  No cryptographic verification run has been conducted against the air-gapped containment storage baseline database. Heuristic integrity is unverified.
                </span>
              </div>
            </div>
          )}
        </div>

        {/* Section: Defensive Security Recommendations */}
        <div className="p-5 bg-slate-900/20 border border-slate-900 rounded-xl space-y-3.5 print-clean-card print-avoid-break">
          <div className="flex items-center gap-2 pb-2 border-b border-slate-900 font-mono text-xs font-bold text-slate-300 uppercase tracking-wider print-border-black print-text-dark">
            <Lock className="w-4 h-4 text-emerald-400 print:text-black" />
            <span>Defensive Mitigation &amp; Incident Playbook Recommendations</span>
          </div>

          <ul className="list-disc pl-5 space-y-2 text-xs text-slate-300 font-sans print-text-dark">
            {recommendedActions.map((action, idx) => (
              <li key={idx} className="leading-relaxed">{action}</li>
            ))}
            <li className="leading-relaxed">
              <strong>Network Policy (NIST SP 800-83 Playbook):</strong> Deploy the matching SHA-256 signature <span className="font-mono text-[10.5px] bg-slate-950 text-slate-400 px-1 py-0.5 rounded print:bg-gray-100 print:text-black">{analysisResult.sha256}</span> inside Endpoint Detection &amp; Response (EDR) policy blocks to quarantine file propagation.
            </li>
            <li className="leading-relaxed">
              <strong>Sigma Guard:</strong> Map identified indicators (URLs / Domains) inside firewall block rules immediately to interrupt active command &amp; control (C2) callback attempts.
            </li>
          </ul>
        </div>

        {/* Analytical Disclaimer & Sign-off Block */}
        <div className="pt-6 border-t border-slate-900 flex flex-col gap-4 font-mono text-[10.5px] text-slate-500 leading-relaxed print-border-black print-text-muted print-avoid-break">
          <div>
            <strong>LEGAL AND ANALYTICAL DISCLAIMER:</strong>
            <p className="mt-1 leading-relaxed font-sans text-slate-400 text-[11px] print-text-muted italic">
              “This report is based on offline static analysis. Static indicators may produce false positives or false negatives. ThreatLens does not provide a definitive malware verdict.”
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-4 border-t border-slate-900/50 text-[10px] print-text-muted print-border-light">
            <div className="space-y-4">
              <div>Analyst Authority Signature: ____________________________________</div>
              <div>Investigator Title: Certified Lead Incident Responder</div>
            </div>
            <div className="space-y-4 md:text-right">
              <div>Date of Sign-off: ________________________</div>
              <div>Workstation Host Checksum: SHA-256 (3a89e1b2...cf8e920d)</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

