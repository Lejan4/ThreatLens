import { ShieldAlert, ArrowLeft } from "lucide-react";
import { useAuth } from "../utils/auth";
import { PageId } from "../types";

interface UnauthorizedPageProps {
  activePage: PageId;
  onBack: () => void;
}

export function UnauthorizedPage({ activePage, onBack }: UnauthorizedPageProps) {
  const { currentUser } = useAuth();

  const getPageTitle = (id: PageId): string => {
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
      default: return id;
    }
  };

  const getRoleBadgeColor = (role: string) => {
    switch (role) {
      case "Administrator": return "bg-rose-950/40 text-rose-400 border border-rose-500/30";
      case "Analyst": return "bg-emerald-950/40 text-emerald-400 border border-emerald-500/30";
      case "Viewer": return "bg-blue-950/40 text-blue-400 border border-blue-500/30";
      default: return "bg-slate-900 text-slate-400 border border-slate-800";
    }
  };

  return (
    <div className="min-h-[50vh] flex flex-col justify-center items-center px-4 py-12">
      <div className="max-w-md w-full bg-slate-900/40 border border-slate-900 rounded-xl p-6 text-center space-y-6 shadow-xl relative overflow-hidden">
        
        {/* Top Danger Accent */}
        <div className="absolute top-0 left-0 w-full h-[2px] bg-gradient-to-r from-rose-500/0 via-rose-500/50 to-rose-500/0" />
        
        <div className="flex justify-center">
          <div className="p-3 bg-rose-950/30 border border-rose-500/20 rounded-full flex items-center justify-center text-rose-400">
            <ShieldAlert className="w-8 h-8" />
          </div>
        </div>

        <div className="space-y-2">
          <span className="text-[10px] uppercase font-bold tracking-widest font-mono text-rose-500">
            SECURITY_CLEARANCE_REQUIRED
          </span>
          <h3 className="text-base font-semibold text-white">
            Access Denied: Unauthorized Page
          </h3>
          <p className="text-xs text-slate-400 leading-relaxed font-sans">
            Your current demonstration role is not authorized to access the <span className="text-slate-200 font-mono font-bold">"{getPageTitle(activePage)}"</span> section.
          </p>
        </div>

        {/* Identity block */}
        <div className="p-3 bg-slate-950/80 border border-slate-900/80 rounded-lg text-left space-y-2 font-mono text-xs">
          <div className="flex justify-between items-center">
            <span className="text-slate-500">Active Operator:</span>
            <span className="text-slate-300 truncate max-w-[180px]">{currentUser?.email}</span>
          </div>
          <div className="flex justify-between items-center">
            <span className="text-slate-500">Security Clearance:</span>
            <span className={`px-2 py-0.5 rounded text-[9px] font-bold ${getRoleBadgeColor(currentUser?.role || "")}`}>
              {currentUser?.role}
            </span>
          </div>
        </div>

        <div className="pt-2">
          <button
            onClick={onBack}
            className="inline-flex items-center gap-1.5 px-4 py-1.5 bg-slate-900 hover:bg-slate-800/80 border border-slate-800 text-slate-300 hover:text-white rounded-lg text-xs font-mono transition-colors cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Return to Dashboard</span>
          </button>
        </div>

      </div>
    </div>
  );
}
