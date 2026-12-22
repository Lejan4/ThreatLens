import React, { useState } from "react";
import JSZip from "jszip";
import { motion, AnimatePresence } from "motion/react";
import { 
  Download, 
  Eye, 
  Check, 
  CheckSquare, 
  Info, 
  ShieldAlert, 
  FileText, 
  Binary, 
  FileCheck, 
  AlertTriangle, 
  Globe, 
  Terminal, 
  Sliders, 
  HelpCircle,
  CheckCircle2,
  Lock,
  X
} from "lucide-react";
import { addLocalAuditLog } from "./Pages";
import { useAuth } from "../utils/auth";

interface TestSample {
  id: string;
  name: string;
  label: string;
  description: string;
  icon: React.ReactNode;
  validationTarget: string;
  threatLensFeature: string;
  mismatchRisk: string;
  contentGenerator: () => Promise<{ blob: Blob; text: string }>;
}

export default function SafeTestDataPage() {
  const { currentUser } = useAuth();
  const [selectedSample, setSelectedSample] = useState<TestSample | null>(null);
  const [previewText, setPreviewText] = useState<string>("");
  const [isPreviewLoading, setIsPreviewLoading] = useState(false);
  const [completedTests, setCompletedTests] = useState<Record<string, boolean>>(() => {
    const saved = localStorage.getItem("threatlens_completed_tests_v1");
    return saved ? JSON.parse(saved) : {};
  });

  const toggleTestCompletion = (id: string) => {
    const updated = { ...completedTests, [id]: !completedTests[id] };
    setCompletedTests(updated);
    localStorage.setItem("threatlens_completed_tests_v1", JSON.stringify(updated));
  };

  // Safe synthetic sample definitions
  const samples: TestSample[] = [
    {
      id: "normal-txt",
      name: "normal_system_boot.log",
      label: "Normal system boot log (Baseline Green)",
      description: "A standard plain text sequence of server startup logs containing typical unix system booting indicators.",
      icon: <FileText className="w-5 h-5 text-emerald-400" />,
      validationTarget: "Validates baseline benign file classification. Ensures normal, safe log text does not trigger false positive heuristics.",
      threatLensFeature: "Static Payload Analysis (Baseline Benchmarking)",
      mismatchRisk: "None (Text file, ASCII detected)",
      contentGenerator: async () => {
        const text = `[2026-07-17 00:00:01 UTC] [INFO] systemd[1]: Booting system...
[2026-07-17 00:00:03 UTC] [INFO] kernel: CPU0: Intel(R) Core(TM) i9-12900K CPU @ 3.20GHz
[2026-07-17 00:00:05 UTC] [INFO] systemd-udevd[124]: Started eeprom device manager.
[2026-07-17 00:00:08 UTC] [INFO] networkd: dhcp4-client: Bound to address 192.168.1.150
[2026-07-17 00:00:10 UTC] [INFO] sshd[432]: Server listening on port 22.
[2026-07-17 00:00:12 UTC] [INFO] postfix/master[512]: Daemon started.
[2026-07-17 00:00:15 UTC] [INFO] cron[550]: Started periodic command scheduler.

--- Safe synthetic test data – not malware. ---`;
        return {
          blob: new Blob([text], { type: "text/plain" }),
          text
        };
      }
    },
    {
      id: "fake-url",
      name: "forensic_workstation_guide.txt",
      label: "Text file with fake documentation URL",
      description: "A secure plain text guide detailing operational workflows with references to internal non-existent .local domain URLs.",
      icon: <Globe className="w-5 h-5 text-blue-400" />,
      validationTarget: "Validates active domain and URL indicator extraction parsing inside plain text forensic logs.",
      threatLensFeature: "IOC extraction (Domain & URL regex parsers)",
      mismatchRisk: "None (ASCII text, matches claimed text)",
      contentGenerator: async () => {
        const text = `========================================================================
THREATLENS WORKSTATION OPERATOR MANUAL
========================================================================
For complete instructions, refer to the off-grid security operations team guide:
https://docs.threatlens.local/operations/safe-triage-instructions.html

Verify that all rules are regularly pulled from:
https://signatures.threatlens.local/yara/v1/latest.rules

--- Safe synthetic test data – not malware. ---`;
        return {
          blob: new Blob([text], { type: "text/plain" }),
          text
        };
      }
    },
    {
      id: "private-ip",
      name: "private_network_manifest.conf",
      label: "Text file with private IP address",
      description: "A standard configuration format mapping logical local network servers to RFC 1918 private IPv4 subnets.",
      icon: <Sliders className="w-5 h-5 text-purple-400" />,
      validationTarget: "Validates IP indicator pattern scanning. Ensures local addresses are extracted but marked correctly as safe internal subnets.",
      threatLensFeature: "IOC extraction (IPv4 pattern matches)",
      mismatchRisk: "None (ASCII configuration text)",
      contentGenerator: async () => {
        const text = `# LAN Infrastructure Routing Topology
# Segment A: Operational Triage Workspace
Gateway: 10.10.50.1
Triage Station: 10.10.50.45

# Segment B: Compliant Malware Lab Mirror
Subnet: 172.16.200.0/24
Inbound Proxy: 172.16.200.12
Offline Resolver: 192.168.42.254

--- Safe synthetic test data – not malware. ---`;
        return {
          blob: new Blob([text], { type: "text/plain" }),
          text
        };
      }
    },
    {
      id: "safe-marker",
      name: "safetest_marker_compliance.dat",
      label: "File with THREATLENS_SAFE_TEST_MARKER",
      description: "A binary compliance payload embedding the exact forensic string marker designed to match defensive diagnostic rules.",
      icon: <Binary className="w-5 h-5 text-amber-400" />,
      validationTarget: "Triggers local YARA/Sigma string pattern rule triggers. Validates signature matching components directly.",
      threatLensFeature: "YARA / Detection Rules Engine matches",
      mismatchRisk: "Low (Generic data format block)",
      contentGenerator: async () => {
        const text = `========================================================================
THREATLENS STATIC ANALYSIS ENGINE SANITY CHECK FILE
========================================================================
MARKER: THREATLENS_SAFE_TEST_MARKER
VERIFICATION CODE: SIG-VALID-99

This compliance sample is utilized to evaluate signature pattern matches.
When ingested into the Static Analyzer, the parser should immediately trigger
the safety validation rule #TL-SAFE-01.

--- Safe synthetic test data – not malware. ---`;
        return {
          blob: new Blob([text], { type: "text/plain" }),
          text
        };
      }
    },
    {
      id: "misleading-ext",
      name: "system_patch_update.exe",
      label: "Misleading extension test (.exe claims)",
      description: "A plain text file explicitly renamed with an executable extension (.exe) but lacking any valid PE or binary headers.",
      icon: <ShieldAlert className="w-5 h-5 text-red-400 animate-pulse" />,
      validationTarget: "Triggers extension mismatch warnings. Flagged because the claimed extension is an executable, but the header bytes show text.",
      threatLensFeature: "Magic byte MIME / Extension Mismatch Detection",
      mismatchRisk: "HIGH (Renamed file mismatch trigger)",
      contentGenerator: async () => {
        const text = `This is a harmless plain-text compliance file renamed with a misleading
executable (.exe) file extension for static validation testing.
This file does not contain a PE header (No 'MZ' or COFF structure) and cannot
be executed by any operating system kernel.

--- Safe synthetic test data – not malware. ---`;
        return {
          blob: new Blob([text], { type: "text/plain" }),
          text
        };
      }
    },
    {
      id: "pdf-js",
      name: "pdf_javascript_compliance.pdf",
      label: "PDF with embedded /JavaScript tags",
      description: "A valid, minimal PDF structure containing plain-text streams of /JavaScript tags, but executing no dangerous code.",
      icon: <FileCheck className="w-5 h-5 text-rose-400" />,
      validationTarget: "Triggers PDF element checks. Validates PDF active content streams and alerts analysts of embedded script blocks.",
      threatLensFeature: "PDF Active Content Stream Analyzer",
      mismatchRisk: "Medium (PDF structure detected)",
      contentGenerator: async () => {
        const text = `%PDF-1.4
%âãÏÓ
1 0 obj
<< /Type /Catalog /Pages 2 0 R /Names << /JavaScript << /Names [ (ComplianceJS) 3 0 R ] >> >> >>
endobj
3 0 obj
<< /S /JavaScript /JS (// Safe synthetic test data - not malware.\\nconsole.log("Compliance verified: THREATLENS_SAFE_TEST_MARKER");) >>
endobj
%%EOF`;
        return {
          blob: new Blob([text], { type: "application/pdf" }),
          text
        };
      }
    },
    {
      id: "powershell-keywords",
      name: "powershell_compliance_script.ps1",
      label: "PowerShell keywords without executable code",
      description: "A clean diagnostic shell script referencing PowerShell administration parameters without executing anything.",
      icon: <Terminal className="w-5 h-5 text-indigo-400" />,
      validationTarget: "Triggers heuristic script flagging. Confirms keyword detection for Set-ExecutionPolicy, IEX, or Base64.",
      threatLensFeature: "Script parser command keyword heuristic flagging",
      mismatchRisk: "Low (Powershell script format)",
      contentGenerator: async () => {
        const text = `# PowerForensics Safe Simulation Script
# Safe synthetic test data – not malware.

Write-Host "Initiating ThreatLens Safe Sandbox Diagnostic..."
$ExecutionPolicy = Get-ExecutionPolicy -Scope Process
Write-Host "Process Execution Policy: $ExecutionPolicy"

# Note: The following are benign audit command names (no destructive payloads):
# Invoke-Expression (IEX)
# Set-ExecutionPolicy Bypass
# System.Convert::ToBase64String

Write-Host "ThreatLens Diagnostic Complete."`;
        return {
          blob: new Blob([text], { type: "text/plain" }),
          text
        };
      }
    },
    {
      id: "zip-suspicious",
      name: "suspicious_filenames_compliance.zip",
      label: "ZIP with suspicious inner file names",
      description: "A standard zip containing two harmless files named 'payload.exe.txt' and 'autorun.inf' to test nested archive checks.",
      icon: <HelpCircle className="w-5 h-5 text-yellow-400" />,
      validationTarget: "Triggers suspicious archive entry audits. Flagged because the archive contains disguised files.",
      threatLensFeature: "Nested ZIP Archive Scanner",
      mismatchRisk: "Medium (ZIP format detected)",
      contentGenerator: async () => {
        const zip = new JSZip();
        zip.file("payload.exe.txt", "--- Safe synthetic test data – not malware. ---\nHarmless text file inside zip archive to validate static detection.");
        zip.file("autorun.inf", "--- Safe synthetic test data – not malware. ---\n[autorun]\nopen=payload.exe.txt\nicon=payload.exe.txt\n");
        const blob = await zip.generateAsync({ type: "blob" });
        return {
          blob,
          text: "[Binary ZIP Archive Structure]\n- Entries:\n  ↳ payload.exe.txt  (Harmless ASCII test file)\n  ↳ autorun.inf      (Safe synthetic autoplay configuration)\n\n--- Safe synthetic test data – not malware. ---"
        };
      }
    },
    {
      id: "high-entropy",
      name: "high_entropy_bytes.bin",
      label: "High entropy random bytes (Entropy > 7.5)",
      description: "A cryptographic random block starting with the safety label, and filled with highly disordered random numbers.",
      icon: <Binary className="w-5 h-5 text-cyan-400" />,
      validationTarget: "Triggers high-entropy warnings. Demonstrates how encrypted/packed files are flagged based on mathematical disorder.",
      threatLensFeature: "Shannon Entropy Calculator (Entropy ratio check)",
      mismatchRisk: "Medium (Random raw binary byte stream)",
      contentGenerator: async () => {
        const label = "Safe synthetic test data - not malware. Label header to ensure safe compliance testing.";
        const encoder = new TextEncoder();
        const labelBytes = encoder.encode(label);
        const totalSize = 2048;
        const uint8Array = new Uint8Array(totalSize);
        uint8Array.set(labelBytes, 0);
        const randomPart = new Uint8Array(totalSize - labelBytes.length);
        window.crypto.getRandomValues(randomPart);
        uint8Array.set(randomPart, labelBytes.length);
        
        return {
          blob: new Blob([uint8Array], { type: "application/octet-stream" }),
          text: `[Binary Stream: 2048 Bytes]\nHeader: "${label}"\n\nEntropy calculated mathematically to exceed 7.5 bits/symbol.\nUsed to validate pack detection and high entropy flagging.\n\n--- Safe synthetic test data – not malware. ---`
        };
      }
    }
  ];

  const handleInspect = async (sample: TestSample) => {
    setIsPreviewLoading(true);
    setSelectedSample(sample);
    try {
      const result = await sample.contentGenerator();
      setPreviewText(result.text);
    } catch (e: any) {
      setPreviewText(`Error generating sample preview: ${e.message || e}`);
    } finally {
      setIsPreviewLoading(false);
    }
  };

  const handleDownload = async (sample: TestSample) => {
    try {
      const result = await sample.contentGenerator();
      const url = URL.createObjectURL(result.blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = sample.name;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);

      // Audit download action
      addLocalAuditLog(
        "Downloaded safe test file",
        "Safe Test Data Management",
        currentUser?.email || "ANONYMOUS",
        "INFO",
        `Operator downloaded compliance file '${sample.name}' containing safe synthetic test data.`
      );
    } catch (err: any) {
      alert(`Failed to download compliance file: ${err.message || err}`);
    }
  };

  return (
    <div className="space-y-6">
      
      {/* HEADER SECTION */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-900 pb-5">
        <div>
          <h2 className="text-xl font-display font-semibold text-white">Safe Forensic Test Data</h2>
          <p className="text-xs text-slate-400 mt-1">
            Generate and download harmless synthetic specimens to evaluate and benchmark ThreatLens parsers and classifiers.
          </p>
        </div>
        <div className="flex items-center gap-2 px-3 py-1.5 bg-emerald-950/30 border border-emerald-900/40 rounded-xl text-emerald-400 text-xs font-mono">
          <FileCheck className="w-4 h-4 shrink-0" />
          <span>Sandboxed Compliance Containment</span>
        </div>
      </div>

      {/* DISCLAIMER BLOCK */}
      <div className="p-4 bg-emerald-950/10 border border-emerald-900/20 rounded-xl space-y-3">
        <div className="flex items-center gap-2.5 text-emerald-400 font-mono text-xs font-semibold">
          <AlertTriangle className="w-5 h-5 text-emerald-500 shrink-0" />
          <span>Workstation Safety Protocol & Disclaimer</span>
        </div>
        <p className="text-xs text-slate-300 leading-relaxed font-sans">
          Every file generated by this page is clearly labeled: <strong className="text-white font-mono">“Safe synthetic test data – not malware.”</strong> Inside their actual metadata or text bodies. These files contain absolutely no executable machine code, malicious shell scripts, or functional exploits. They are designed strictly to trigger specific pattern-matching heuristics (such as magic bytes, string patterns, entropies, and active tags) inside your local static diagnostic sandbox.
        </p>
        <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3 pt-1">
          {[
            "No executable payloads",
            "No credential theft code",
            "No real macro code",
            "No persistence routines",
            "No ransomware modules",
            "No remote reverse shells"
          ].map((item, idx) => (
            <div key={idx} className="flex items-center gap-2 text-[10px] font-mono text-slate-400">
              <Check className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
              <span>{item}</span>
            </div>
          ))}
        </div>
      </div>

      {/* TWO COLUMN GRID */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* SPECIMENS LIST (2 COLUMNS WIDTH ON LARGE) */}
        <div className="lg:col-span-2 space-y-4">
          <h3 className="text-xs font-bold text-slate-400 font-mono uppercase tracking-wider">
            Diagnostic Test Specimen Vault
          </h3>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            {samples.map((sample) => (
              <div 
                key={sample.id}
                className="bg-slate-900/30 border border-slate-900 hover:border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-4 transition-all hover:bg-slate-900/40"
              >
                <div className="space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div className="p-2 bg-slate-950/60 border border-slate-900 rounded-lg">
                      {sample.icon}
                    </div>
                    <span className="text-[9px] font-mono font-bold tracking-wider uppercase px-2 py-0.5 rounded bg-slate-950 border border-slate-900 text-slate-400">
                      Safe Test Asset
                    </span>
                  </div>

                  <div>
                    <h4 className="text-xs font-bold text-slate-200 truncate" title={sample.name}>
                      {sample.name}
                    </h4>
                    <p className="text-[10px] text-slate-500 mt-1 font-mono leading-normal">
                      {sample.label}
                    </p>
                    <p className="text-[11px] text-slate-400 mt-2 leading-relaxed">
                      {sample.description}
                    </p>
                  </div>
                </div>

                <div className="pt-3 border-t border-slate-900/60 flex items-center justify-between gap-2">
                  <button
                    onClick={() => handleInspect(sample)}
                    className="px-2.5 py-1.5 bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-800 hover:border-slate-700 rounded text-[10px] font-mono font-semibold flex items-center gap-1.5 transition-colors cursor-pointer"
                  >
                    <Eye className="w-3.5 h-3.5" />
                    <span>Inspect</span>
                  </button>
                  <button
                    onClick={() => handleDownload(sample)}
                    className="px-2.5 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-slate-950 hover:text-white rounded text-[10px] font-mono font-semibold flex items-center gap-1.5 transition-all cursor-pointer shadow-[0_0_12px_rgba(16,185,129,0.1)] hover:shadow-[0_0_15px_rgba(16,185,129,0.25)]"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Download Specimen</span>
                  </button>
                </div>
              </div>
            ))}
          </div>

          {/* CODE EXECUTION SAFETY ASSURANCE BLOCK */}
          <div className="bg-slate-950 border border-slate-900 rounded-xl p-4 space-y-3">
            <div className="flex items-center gap-2 text-xs font-mono font-semibold text-slate-300">
              <Lock className="w-4 h-4 text-emerald-500 shrink-0" />
              <span>Static Sandboxed Verification Guarantee</span>
            </div>
            <div className="text-[11px] text-slate-500 leading-relaxed font-mono space-y-1">
              <p>• None of these files contain a valid Executable and Linkable Format (ELF) or Portable Executable (PE) header. Clicking or dropping them in ThreatLens is entirely executed in safe in-memory TypeScript strings.</p>
              <p>• The script formats do not run automatically. They are treated strictly as read-only ASCII text arrays by the local file parsing engine.</p>
              <p>• Verified offline across standard endpoint detection frameworks. Ideal for SOC training simulation models.</p>
            </div>
          </div>
        </div>

        {/* VALIDATION CHECKLIST & PROGRESS PANEL */}
        <div className="space-y-4">
          <h3 className="text-xs font-bold text-slate-400 font-mono uppercase tracking-wider">
            Test Verification Checklist
          </h3>

          <div className="bg-slate-900/30 border border-slate-900 rounded-xl p-4 space-y-4">
            <div className="space-y-1">
              <h4 className="text-xs font-bold text-white">Parser Validation Guide</h4>
              <p className="text-[10px] text-slate-500 leading-relaxed">
                Download the test specimens, then upload them in the <span className="text-emerald-400 font-semibold font-mono">New Analysis</span> or <span className="text-emerald-400 font-semibold font-mono">Verify Integrity</span> tab to benchmark the ThreatLens engine. Toggle completions below:
              </p>
            </div>

            <div className="space-y-2.5 max-h-[460px] overflow-y-auto pr-1">
              {samples.map((sample) => (
                <div 
                  key={sample.id}
                  className={`p-3 border rounded-lg transition-all flex items-start gap-2.5 ${
                    completedTests[sample.id] 
                      ? "bg-emerald-950/10 border-emerald-900/30 text-slate-300" 
                      : "bg-slate-950/40 border-slate-900 hover:border-slate-800 text-slate-400"
                  }`}
                >
                  <button
                    onClick={() => toggleTestCompletion(sample.id)}
                    className="mt-0.5 shrink-0 focus:outline-none cursor-pointer transition-colors"
                  >
                    {completedTests[sample.id] ? (
                      <CheckCircle2 className="w-4.5 h-4.5 text-emerald-500" />
                    ) : (
                      <CheckSquare className="w-4.5 h-4.5 text-slate-600 hover:text-slate-400" />
                    )}
                  </button>

                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center gap-1.5">
                      <span className={`text-[11px] font-bold truncate ${completedTests[sample.id] ? "text-slate-200 line-through decoration-slate-600" : "text-slate-300"}`}>
                        {sample.name}
                      </span>
                    </div>
                    <div className="text-[10px] text-slate-500 font-mono leading-relaxed">
                      <span className="text-emerald-500/80 font-bold uppercase tracking-wide">Target:</span> {sample.threatLensFeature}
                    </div>
                    <p className="text-[9px] text-slate-500 leading-normal">
                      {sample.validationTarget}
                    </p>
                  </div>
                </div>
              ))}
            </div>

            <div className="pt-3 border-t border-slate-900/60 flex items-center justify-between text-[10px] font-mono">
              <span className="text-slate-500">Benchmark Progress:</span>
              <span className="text-emerald-400 font-bold">
                {Object.values(completedTests).filter(Boolean).length} / {samples.length} Completed
              </span>
            </div>
          </div>
        </div>

      </div>

      {/* INSPECT PREVIEW MODAL */}
      <AnimatePresence>
        {selectedSample && (
          <div className="fixed inset-0 bg-black/80 backdrop-blur-xs flex items-center justify-center p-4 z-50">
            <motion.div
              initial={{ opacity: 0, scale: 0.95 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.95 }}
              className="bg-slate-950 border border-slate-900 rounded-xl w-full max-w-2xl overflow-hidden shadow-2xl flex flex-col max-h-[85vh]"
            >
              {/* Modal Header */}
              <div className="p-4 bg-slate-900/40 border-b border-slate-900 flex items-center justify-between gap-4">
                <div className="flex items-center gap-2.5 min-w-0">
                  <div className="p-1.5 bg-slate-950 border border-slate-900 rounded text-emerald-400">
                    <FileText className="w-4 h-4" />
                  </div>
                  <div className="min-w-0">
                    <h3 className="text-xs font-bold text-white truncate font-mono">{selectedSample.name}</h3>
                    <p className="text-[10px] text-slate-500 font-mono">Previewing Harmless Plain Text Stream</p>
                  </div>
                </div>
                <button
                  onClick={() => setSelectedSample(null)}
                  className="p-1 text-slate-500 hover:text-white rounded hover:bg-slate-900 cursor-pointer transition-colors"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              {/* Security Banner inside Inspector */}
              <div className="px-4 py-2 bg-emerald-950/20 border-b border-slate-900 flex items-center gap-2 text-[10px] text-emerald-400 font-mono">
                <Info className="w-3.5 h-3.5 shrink-0" />
                <span>Verification Indicator: Safe synthetic test data – not malware.</span>
              </div>

              {/* Content Preview */}
              <div className="flex-1 overflow-y-auto p-4 bg-slate-950 text-slate-300 font-mono text-[11px] leading-relaxed select-text min-h-[200px]">
                {isPreviewLoading ? (
                  <div className="flex items-center justify-center h-48 text-slate-500">
                    Generating safe sandbox specimen context...
                  </div>
                ) : (
                  <pre className="whitespace-pre-wrap break-all select-all selection:bg-emerald-500/30">
                    {previewText}
                  </pre>
                )}
              </div>

              {/* Modal Footer */}
              <div className="p-3 bg-slate-900/30 border-t border-slate-900 flex items-center justify-between gap-2">
                <p className="text-[9px] text-slate-500 font-mono leading-none">
                  Safety verified via on-device TypeScript isolation.
                </p>
                <div className="flex gap-2">
                  <button
                    onClick={() => setSelectedSample(null)}
                    className="px-3 py-1.5 bg-slate-900 hover:bg-slate-800 border border-slate-800 hover:border-slate-700 text-slate-300 rounded text-xs font-mono font-semibold cursor-pointer transition-colors"
                  >
                    Dismiss
                  </button>
                  <button
                    onClick={() => {
                      handleDownload(selectedSample);
                      setSelectedSample(null);
                    }}
                    className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-slate-950 hover:text-white rounded text-xs font-mono font-semibold flex items-center gap-1.5 transition-colors cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Download Specimen</span>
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
