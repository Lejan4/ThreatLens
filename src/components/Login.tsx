import React, { useState } from "react";
import { useAuth } from "../utils/auth";
import { Shield, Lock, ArrowRight, AlertTriangle, KeyRound } from "lucide-react";
import { addLocalAuditLog } from "./Pages";

export function Login() {
  const { login } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!email.trim() || !password.trim()) {
      setError("Please fill in all credential fields.");
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const result = await login(email, password);
      if (result.success) {
        addLocalAuditLog(
          "Analyst logged in",
          "System Operations",
          email.toLowerCase(),
          "INFO",
          `Demonstration workstation session authenticated successfully for user: ${email}`
        );
      } else {
        setError(result.error || "Login failed.");
        addLocalAuditLog(
          "Authentication failed",
          "System Operations",
          email.toLowerCase(),
          "HIGH",
          `Failed workstation login attempt for user: ${email}. Reason: Incorrect credentials.`
        );
      }
    } catch (err: any) {
      setError("A processing error occurred during authentication.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col justify-center items-center px-4 py-12 relative overflow-hidden select-none">
      {/* Background ambient gradient overlays */}
      <div className="absolute inset-0 bg-[radial-gradient(ellipse_80%_80%_at_50%_-20%,rgba(16,185,129,0.05),rgba(0,0,0,0))] pointer-events-none" />
      <div className="absolute inset-0 bg-[linear-gradient(to_right,rgba(255,255,255,0.01)_1px,transparent_1px),linear-gradient(to_bottom,rgba(255,255,255,0.01)_1px,transparent_1px)] bg-[size:4rem_4rem] [mask-image:radial-gradient(ellipse_60%_50%_at_50%_40%,#000_70%,transparent_100%)] pointer-events-none" />

      {/* Main Container */}
      <div className="w-full max-w-md bg-slate-900/60 border border-slate-900 rounded-2xl p-6 md:p-8 shadow-2xl backdrop-blur-sm relative z-10 space-y-6">
        
        {/* Top security badge */}
        <div className="flex flex-col items-center text-center space-y-3">
          <div className="p-3 bg-emerald-950/40 border border-emerald-500/20 rounded-xl flex items-center justify-center shadow-[0_0_20px_rgba(16,185,129,0.1)]">
            <Shield className="w-8 h-8 text-emerald-400 stroke-[1.5]" />
          </div>
          <div className="space-y-1">
            <h2 className="text-xl md:text-2xl font-display font-semibold tracking-tight text-white">
              ThreatLens Workstation
            </h2>
            <p className="text-xs text-slate-400 font-mono">
              Local Sandbox Forensic Authentication
            </p>
          </div>
        </div>

        {/* Required demonstration and portfolio notice */}
        <div className="p-3.5 bg-amber-950/20 border border-amber-500/10 rounded-lg flex gap-3 items-start">
          <AlertTriangle className="w-5 h-5 text-amber-500 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <span className="text-[10px] uppercase font-bold tracking-wider font-mono text-amber-400 block">Demonstration Disclaimer</span>
            <p className="text-[10.5px] text-amber-200/80 leading-normal font-sans">
              “This browser-only authentication is intended for demonstration and portfolio use. It is not production-grade authentication.”
            </p>
          </div>
        </div>

        {/* Login Form */}
        <form onSubmit={handleSubmit} className="space-y-4">
          {error && (
            <div className="p-3 bg-rose-950/20 border border-rose-500/15 rounded text-xs text-rose-400 font-mono leading-relaxed">
              ⚠️ {error}
            </div>
          )}

          <div className="space-y-1.5">
            <label className="text-[10px] uppercase font-bold tracking-wider font-mono text-slate-400 block">
              Analyst Identifier (Email)
            </label>
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="e.g. analyst@threatlens.local"
              className="w-full bg-slate-950 border border-slate-900 focus:border-emerald-500/40 rounded-lg px-3.5 py-2 text-xs font-mono text-slate-200 focus:outline-none transition-colors placeholder:text-slate-700"
              required
            />
          </div>

          <div className="space-y-1.5">
            <label className="text-[10px] uppercase font-bold tracking-wider font-mono text-slate-400 block">
              Workstation Passphrase
            </label>
            <div className="relative">
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full bg-slate-950 border border-slate-900 focus:border-emerald-500/40 rounded-lg pl-3.5 pr-9 py-2 text-xs font-mono text-slate-200 focus:outline-none transition-colors placeholder:text-slate-700"
                required
              />
              <KeyRound className="absolute right-3 top-2.5 w-4 h-4 text-slate-700" />
            </div>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-slate-950 hover:text-white font-semibold text-xs rounded-lg transition-colors cursor-pointer"
          >
            {loading ? "Authenticating Sandbox..." : "Sign In to Workstation"}
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </form>

      </div>

      <div className="mt-8 text-slate-600 font-mono text-[10px] tracking-widest uppercase">
        SECURE AIR-GAPPED FORENSIC WORKBENCH
      </div>
    </div>
  );
}
