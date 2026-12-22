/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useState, useEffect } from "react";
import { motion, AnimatePresence } from "motion/react";
import { 
  Shield, 
  Lock, 
  HardDrive, 
  Terminal, 
  FileText, 
  Binary, 
  Activity,
  LayoutDashboard,
  Briefcase,
  History as HistoryIcon,
  Database,
  Code,
  ClipboardList,
  Settings as SettingsIcon,
  HelpCircle,
  Menu,
  X,
  ArrowRight,
  ArrowLeft,
  Server,
  FileCheck,
  LogOut,
  User,
  FlaskConical
} from "lucide-react";
import { PageId } from "./types";
import { PageRenderer, addLocalAuditLog } from "./components/Pages";
import { useAuth } from "./utils/auth";
import { Login } from "./components/Login";
import { UnauthorizedPage } from "./components/Unauthorized";

export default function App() {
  const { currentUser, logout, canAccessPage } = useAuth();
  const [view, setView] = useState<"landing" | "workspace">("landing");
  const [activePage, setActivePage] = useState<PageId>("dashboard");
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  useEffect(() => {
    const sessionActive = sessionStorage.getItem("threatlens_session_active_v1");
    if (!sessionActive) {
      sessionStorage.setItem("threatlens_session_active_v1", "true");
      addLocalAuditLog(
        "Application session started",
        "System Operations",
        "SESSION-INIT",
        "INFO",
        "ThreatLens secure forensic workstation started and active in sandboxed containment mode."
      );
    }
  }, []);

  // Categories for the enterprise-level SOC layout
  const navigationGroups = [
    {
      title: "Operations Center",
      items: [
        { id: "dashboard", label: "Dashboard" },
        { id: "cases", label: "Cases" },
        { id: "new-analysis", label: "New Analysis" },
        { id: "history", label: "Analysis History" },
        { id: "integrity", label: "Verify Integrity" },
      ] as const
    },
    {
      title: "Threat Intelligence",
      items: [
        { id: "indicators", label: "Indicators" },
        { id: "rules", label: "Detection Rules" },
        { id: "reports", label: "Reports" },
      ] as const
    },
    {
      title: "System & Compliance",
      items: [
        { id: "safe-test-data", label: "Safe Test Data" },
        { id: "audit", label: "Audit Log" },
        { id: "settings", label: "Settings" },
        { id: "about", label: "About" },
      ] as const
    }
  ];

  function getPageIcon(id: PageId, className = "w-4 h-4") {
    switch (id) {
      case "dashboard":
        return <LayoutDashboard className={className} />;
      case "cases":
        return <Briefcase className={className} />;
      case "new-analysis":
        return <HardDrive className={className} />;
      case "history":
        return <HistoryIcon className={className} />;
      case "integrity":
        return <FileCheck className={className} />;
      case "indicators":
        return <Database className={className} />;
      case "rules":
        return <Code className={className} />;
      case "reports":
        return <FileText className={className} />;
      case "audit":
        return <ClipboardList className={className} />;
      case "settings":
        return <SettingsIcon className={className} />;
      case "about":
        return <HelpCircle className={className} />;
      case "safe-test-data":
        return <FlaskConical className={className} />;
    }
  }

  function getPageTitle(id: PageId): string {
    switch (id) {
      case "dashboard": return "Security Dashboard";
      case "cases": return "Investigation Cases";
      case "new-analysis": return "Static Payload Analysis";
      case "history": return "Analysis History Logs";
      case "integrity": return "Sample Integrity Verification";
      case "indicators": return "Indicators of Compromise (IOC)";
      case "rules": return "Detection Signatures";
      case "reports": return "Analysis & Briefing Reports";
      case "audit": return "Platform Access Audit Log";
      case "settings": return "Workstation Settings";
      case "about": return "About ThreatLens";
      case "safe-test-data": return "Safe Synthetic Test Data Generator";
      default: return "Dashboard";
    }
  }

  if (!currentUser) {
    return <Login />;
  }

  return (
    <div id="app-container" className="min-h-screen bg-slate-950 text-slate-100 font-sans flex flex-col selection:bg-emerald-500/30 selection:text-emerald-300 antialiased overflow-x-hidden">
      
      {/* Background ambient gradient overlays */}
      <div className="absolute inset-0 bg-[radial-gradient(ellipse_80%_80%_at_50%_-20%,rgba(16,185,129,0.06),rgba(0,0,0,0))] pointer-events-none" />
      <div className="absolute inset-0 bg-[linear-gradient(to_right,rgba(255,255,255,0.01)_1px,transparent_1px),linear-gradient(to_bottom,rgba(255,255,255,0.01)_1px,transparent_1px)] bg-[size:4rem_4rem] [mask-image:radial-gradient(ellipse_60%_50%_at_50%_40%,#000_70%,transparent_100%)] pointer-events-none" />

      <AnimatePresence mode="wait">
        {view === "landing" ? (
          <motion.main
            key="landing"
            initial={{ opacity: 0, y: 15 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -15 }}
            transition={{ duration: 0.35 }}
            className="flex-1 flex flex-col justify-center items-center px-4 py-16 relative z-10"
          >
            {/* Top Security Emblem */}
            <motion.div
              initial={{ scale: 0.9, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              transition={{ delay: 0.1, duration: 0.4 }}
              className="mb-8 p-3 bg-emerald-950/40 border border-emerald-500/20 rounded-2xl shadow-[0_0_30px_-5px_rgba(16,185,129,0.15)] flex items-center justify-center"
            >
              <Shield className="w-12 h-12 text-emerald-400 stroke-[1.5]" />
            </motion.div>

            {/* Title & Subtitle */}
            <div className="text-center max-w-2xl mx-auto space-y-4 mb-10">
              <h1 id="landing-title" className="text-4xl md:text-5xl font-display font-bold tracking-tight text-white bg-clip-text text-transparent bg-gradient-to-b from-white via-slate-100 to-slate-400">
                ThreatLens
              </h1>
              <p id="landing-subtitle" className="text-base md:text-lg text-slate-400 font-normal tracking-wide leading-relaxed">
                Offline Malware Triage and Static File Analysis Platform
              </p>
            </div>

            {/* Professional Card Component */}
            <motion.div
              id="feature-card"
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ delay: 0.15 }}
              className="max-w-md w-full bg-slate-900/80 border border-slate-800 rounded-xl p-6 text-center shadow-[0_4px_30px_rgba(0,0,0,0.4)] backdrop-blur-sm relative overflow-hidden group hover:border-emerald-500/30 transition-all duration-300"
            >
              {/* Decorative accent lines */}
              <div className="absolute top-0 left-0 w-full h-[2px] bg-gradient-to-r from-emerald-500/0 via-emerald-500/40 to-emerald-500/0" />
              
              <div className="flex justify-center mb-4 text-emerald-400/80">
                <Lock className="w-8 h-8 stroke-[1.5]" />
              </div>
              
              <p className="text-slate-300 text-sm font-medium leading-relaxed">
                Analyze suspicious files without executing or uploading them.
              </p>

              <div className="mt-4 flex justify-center space-x-2">
                <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-xs font-mono bg-emerald-950/60 text-emerald-400 border border-emerald-500/20">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                  100% Client-Side
                </span>
                <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-xs font-mono bg-slate-950/60 text-slate-400 border border-slate-800">
                  Air-Gapped Ready
                </span>
              </div>
            </motion.div>

            {/* Action CTA Button */}
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              transition={{ delay: 0.2 }}
              className="mt-10"
            >
              <button
                id="btn-open-dashboard"
                onClick={() => setView("workspace")}
                className="inline-flex items-center gap-2 px-6 py-3 bg-emerald-600 hover:bg-emerald-500 text-slate-950 hover:text-white font-semibold text-sm rounded-lg shadow-[0_0_20px_rgba(16,185,129,0.2)] hover:shadow-[0_0_25px_rgba(16,185,129,0.4)] transition-all duration-200 cursor-pointer group active:scale-[0.98]"
              >
                Open Dashboard
                <ArrowRight className="w-4 h-4 transition-transform duration-200 group-hover:translate-x-1" />
              </button>
            </motion.div>

            {/* Footer with passive status */}
            <div className="absolute bottom-6 text-slate-600 font-mono text-[11px] tracking-widest text-center uppercase">
              ThreatLens v1.0.0 • Verified Secure Workspace
            </div>
          </motion.main>
        ) : (
          <motion.div
            key="workspace"
            initial={{ opacity: 0, y: 15 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -15 }}
            transition={{ duration: 0.35 }}
            className="flex-1 flex flex-col h-screen overflow-hidden relative z-10"
          >
            {/* TOP HEADER */}
            <header className="border-b border-slate-900 bg-slate-950/80 backdrop-blur-md px-6 py-4 flex items-center justify-between shrink-0 relative z-20 print:hidden">
              <div className="flex items-center gap-4">
                {/* Back to landing button */}
                <button
                  onClick={() => setView("landing")}
                  className="p-2 -ml-2 rounded-lg hover:bg-slate-900 text-slate-400 hover:text-slate-200 transition-colors cursor-pointer flex items-center gap-1.5 text-xs font-semibold"
                  title="Return to Welcome Screen"
                >
                  <ArrowLeft className="w-4 h-4" />
                  <span className="hidden sm:inline">Landing</span>
                </button>
                <div className="h-5 w-px bg-slate-800" />
                
                {/* App Name and current title */}
                <div className="flex items-center gap-2">
                  <Shield className="w-5 h-5 text-emerald-400 shrink-0" />
                  <span className="font-display font-semibold tracking-wide text-white flex items-center gap-2 text-sm sm:text-base">
                    ThreatLens 
                    <span className="hidden md:inline text-slate-600 font-normal">/</span> 
                    <span className="text-slate-300 font-medium text-xs sm:text-sm bg-slate-900 px-2 py-0.5 rounded border border-slate-800/60 max-w-[180px] sm:max-w-none truncate">
                      {getPageTitle(activePage)}
                    </span>
                  </span>
                </div>
              </div>

              {/* Header Right */}
              <div className="flex items-center gap-3">
                {/* User display & Role badge */}
                {currentUser && (
                  <div className="hidden sm:flex items-center gap-2.5 bg-slate-900/40 border border-slate-900 px-3 py-1 rounded-lg">
                    <div className="flex flex-col text-right">
                      <span className="text-[11px] font-semibold text-slate-200">{currentUser.fullName}</span>
                      <span className="text-[9px] font-mono text-slate-500">{currentUser.email}</span>
                    </div>
                    <span className={`px-2 py-0.5 rounded text-[9px] font-bold font-mono uppercase tracking-wider ${
                      currentUser.role === "Administrator"
                        ? "bg-rose-950/40 text-rose-400 border border-rose-500/30"
                        : currentUser.role === "Analyst"
                        ? "bg-emerald-950/40 text-emerald-400 border border-emerald-500/30"
                        : "bg-blue-950/40 text-blue-400 border border-blue-500/30"
                    }`}>
                      {currentUser.role}
                    </span>
                  </div>
                )}

                {currentUser && (
                  <button
                    onClick={() => {
                      addLocalAuditLog(
                        "Analyst logged out",
                        "System Operations",
                        currentUser.email,
                        "INFO",
                        `Demonstration workstation session terminated for user: ${currentUser.email}`
                      );
                      logout();
                    }}
                    className="p-2 bg-slate-900/60 hover:bg-rose-950/20 border border-slate-800 hover:border-rose-900/30 text-slate-400 hover:text-rose-400 rounded-lg transition-colors cursor-pointer flex items-center gap-1.5 text-xs font-mono"
                    title="Sign Out of Workstation"
                  >
                    <LogOut className="w-3.5 h-3.5" />
                    <span className="hidden lg:inline">Sign Out</span>
                  </button>
                )}

                <div className="hidden lg:flex items-center gap-2 text-xs font-mono text-slate-400 bg-slate-900/40 border border-slate-900 px-3 py-1 rounded">
                  <div className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                  <span>Sandbox: Secure</span>
                </div>

                {/* Mobile Menu Button */}
                <button
                  onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
                  className="md:hidden p-2 bg-slate-900 hover:bg-slate-800 text-slate-300 hover:text-white rounded border border-slate-800 cursor-pointer"
                  aria-label="Toggle Navigation Menu"
                >
                  {mobileMenuOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
                </button>
              </div>
            </header>

            {/* WORKSPACE CONTENT SHELL */}
            <div className="flex-1 flex overflow-hidden relative">
              
              {/* DESKTOP SIDEBAR */}
              <aside className="w-64 border-r border-slate-900 bg-slate-950/40 p-4 space-y-6 hidden md:flex flex-col shrink-0 overflow-y-auto print:hidden">
                <div className="flex-1 space-y-6">
                  {navigationGroups.map((group, groupIdx) => (
                    <div key={groupIdx} className="space-y-1.5">
                      <div className="text-slate-500 font-mono text-[9px] uppercase tracking-wider px-3 mb-2">
                        {group.title}
                      </div>
                      <div className="space-y-0.5">
                        {group.items.map((item) => {
                          const hasAccess = canAccessPage(item.id);
                          return (
                            <button
                              key={item.id}
                              onClick={() => {
                                setActivePage(item.id);
                                setMobileMenuOpen(false);
                              }}
                              className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
                                activePage === item.id
                                  ? "bg-emerald-950/50 text-emerald-400 border-l-2 border-emerald-500"
                                  : hasAccess
                                  ? "text-slate-400 hover:bg-slate-900/60 hover:text-slate-200"
                                  : "text-slate-600 hover:bg-slate-900/10 hover:text-slate-500"
                              }`}
                            >
                              <div className="flex items-center gap-3 min-w-0">
                                {getPageIcon(item.id, "w-4 h-4 shrink-0")}
                                <span className="truncate">{item.label}</span>
                              </div>
                              {!hasAccess && (
                                <Lock className="w-3 h-3 text-slate-700 shrink-0" />
                              )}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  ))}
                </div>

                {/* Static Air-gapped compliance card */}
                <div className="p-3 bg-slate-900/40 border border-slate-900 rounded-lg space-y-2">
                  <div className="flex items-center gap-1.5 text-[10px] text-emerald-400 font-mono">
                    <Lock className="w-3.5 h-3.5" />
                    <span>AIR-GAP COMPLIANT</span>
                  </div>
                  <p className="text-[10px] text-slate-500 leading-normal">
                    Operations restricted to client sandbox. Safe for offline execution networks.
                  </p>
                </div>
              </aside>

              {/* MOBILE DROPDOWN DRAWER */}
              <AnimatePresence>
                {mobileMenuOpen && (
                  <motion.div
                    initial={{ opacity: 0, y: -10 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: -10 }}
                    transition={{ duration: 0.15 }}
                    className="absolute top-0 inset-x-0 bg-slate-950 border-b border-slate-900 z-50 p-6 space-y-6 md:hidden max-h-[calc(100vh-4rem)] overflow-y-auto shadow-2xl"
                  >
                    {navigationGroups.map((group, groupIdx) => (
                      <div key={groupIdx} className="space-y-2">
                        <div className="text-slate-500 font-mono text-[9px] uppercase tracking-wider px-1">
                          {group.title}
                        </div>
                        <div className="grid grid-cols-2 gap-2">
                          {group.items.map((item) => {
                            const hasAccess = canAccessPage(item.id);
                            return (
                              <button
                                key={item.id}
                                onClick={() => {
                                  setActivePage(item.id);
                                  setMobileMenuOpen(false);
                                }}
                                className={`flex items-center justify-between px-3 py-2.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer text-left ${
                                  activePage === item.id
                                    ? "bg-emerald-950/50 text-emerald-400 border border-emerald-500/30"
                                    : hasAccess
                                    ? "bg-slate-900/40 text-slate-400 hover:bg-slate-900 hover:text-slate-200"
                                    : "bg-slate-950 text-slate-600 hover:text-slate-400 border border-slate-900/40"
                                }`}
                              >
                                <div className="flex items-center gap-2.5 min-w-0">
                                  {getPageIcon(item.id, "w-3.5 h-3.5 shrink-0")}
                                  <span className="truncate">{item.label}</span>
                                </div>
                                {!hasAccess && (
                                  <Lock className="w-3 h-3 text-slate-700 shrink-0" />
                                )}
                              </button>
                            );
                          })}
                        </div>
                      </div>
                    ))}
                    
                    <div className="pt-4 border-t border-slate-900 flex justify-between items-center text-[10px] text-slate-500 font-mono">
                      <span>STATION: SECURE_CORE</span>
                      <span>v1.0.0</span>
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>

              {/* MAIN CONTENT AREA */}
              <main className="flex-1 bg-slate-950/10 p-4 sm:p-6 overflow-y-auto relative flex flex-col min-w-0">
                <div className="flex-1 max-w-5xl w-full mx-auto pb-8">
                  {canAccessPage(activePage) ? (
                    <PageRenderer activePage={activePage} onNavigateToPage={setActivePage} />
                  ) : (
                    <UnauthorizedPage activePage={activePage} onBack={() => setActivePage("dashboard")} />
                  )}
                </div>

                {/* WORKSPACE FOOTER */}
                <footer className="border-t border-slate-900/60 mt-auto pt-4 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 text-[10px] text-slate-500 font-mono shrink-0 print:hidden">
                  <div className="flex items-center gap-1.5">
                    <Server className="w-3.5 h-3.5 text-emerald-500/60" />
                    <span>THREATLENS OPERATIONS WORKSTATION v1.0.0</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
                    <span>AIR-GAPPED STATIC TRIAGE CORE ENFORCED</span>
                  </div>
                </footer>
              </main>

            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
