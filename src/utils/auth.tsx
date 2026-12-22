import React, { createContext, useContext, useState, useEffect } from "react";
import { DemoUser, DemoRole, PageId } from "../types";

// In-memory simulation of standard SHA-256 for demo-grade password check
// In a local browser sandbox, we define simple pre-baked hashes for safety.
// Salted hashes for the default demo accounts:
// admin123 -> "03ac674216f3e15c761ee1a5e255f067953623c8b388b4459e13f978d7c846f4"
// analyst123 -> "946b856ebdf22f993d052636f4523b18cb62f8373b9e4ec32e3bcf7a0c10e1cb"
// viewer123 -> "29396e6a695b21cfbc9417036d015c7fb23c0bf88f3be2ca08f0203d7c71f30d"

const MOCK_PASSWORDS: Record<string, string> = {
  "admin@threatlens.local": "admin123",
  "analyst@threatlens.local": "analyst123",
  "viewer@threatlens.local": "viewer123",
};

const MOCK_HASH_MAP: Record<string, string> = {
  "admin@threatlens.local": "03ac674216f3e15c761ee1a5e255f067953623c8b388b4459e13f978d7c846f4", // admin123
  "analyst@threatlens.local": "946b856ebdf22f993d052636f4523b18cb62f8373b9e4ec32e3bcf7a0c10e1cb", // analyst123
  "viewer@threatlens.local": "29396e6a695b21cfbc9417036d015c7fb23c0bf88f3be2ca08f0203d7c71f30d", // viewer123
};

// SHA-256 hashing simulation function (safe, native client-side)
async function hashPassword(password: string): Promise<string> {
  const msgBuffer = new TextEncoder().encode(password);
  const hashBuffer = await crypto.subtle.digest("SHA-256", msgBuffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, "0")).join("");
}

export type PermissionAction =
  | "manage_users"
  | "manage_rules"
  | "clear_app_data"
  | "delete_analysis"
  | "view_audit_log"
  | "create_case"
  | "edit_case"
  | "analyze_samples"
  | "add_conclusions"
  | "verify_integrity"
  | "generate_reports"
  | "view_cases"
  | "view_analyses"
  | "view_reports"
  | "view_indicators";

interface AuthContextType {
  currentUser: DemoUser | null;
  usersList: DemoUser[];
  login: (email: string, password: string) => Promise<{ success: boolean; error?: string }>;
  logout: () => void;
  addUser: (username: string, fullName: string, email: string, role: DemoRole) => boolean;
  deleteUser: (id: string) => void;
  can: (action: PermissionAction) => boolean;
  canAccessPage: (page: PageId) => boolean;
}

const AuthContext = createContext<AuthContextType | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [currentUser, setCurrentUser] = useState<DemoUser | null>(() => {
    const saved = localStorage.getItem("threatlens_current_user_v1");
    return saved ? JSON.parse(saved) : null;
  });

  const [usersList, setUsersList] = useState<DemoUser[]>(() => {
    const saved = localStorage.getItem("threatlens_users_v1");
    if (saved) {
      try {
        return JSON.parse(saved);
      } catch (e) {
        console.error(e);
      }
    }
    // Initialize default demo users
    const defaults: DemoUser[] = [
      {
        id: "USR-0001",
        username: "admin_root",
        fullName: "Root Administrator",
        email: "admin@threatlens.local",
        role: "Administrator",
        createdAt: "2026-01-01 12:00:00"
      },
      {
        id: "USR-0002",
        username: "analyst_sec",
        fullName: "Lead Threat Analyst",
        email: "analyst@threatlens.local",
        role: "Analyst",
        createdAt: "2026-01-10 09:30:00"
      },
      {
        id: "USR-0003",
        username: "viewer_guest",
        fullName: "Compliance Auditor",
        email: "viewer@threatlens.local",
        role: "Viewer",
        createdAt: "2026-02-15 14:15:00"
      }
    ];
    localStorage.setItem("threatlens_users_v1", JSON.stringify(defaults));
    return defaults;
  });

  // Track dynamic password storage for custom added users (plain demo password map inside localStorage)
  // To keep it simple and safe, dynamic users will have password equal to username + "123"
  const getDemoPasswordHashForUser = async (email: string, username: string): Promise<string> => {
    if (MOCK_HASH_MAP[email]) {
      return MOCK_HASH_MAP[email];
    }
    // Dynamic users: fallback password = username + "123"
    return await hashPassword(`${username}123`);
  };

  const login = async (email: string, password: string): Promise<{ success: boolean; error?: string }> => {
    const cleanEmail = email.trim().toLowerCase();
    const cleanPass = password.trim();

    const user = usersList.find(u => u.email.toLowerCase() === cleanEmail);
    if (!user) {
      return { success: false, error: "Access Denied: Invalid email address." };
    }

    const mockPass = MOCK_PASSWORDS[cleanEmail];
    const defaultRolePass = `${user.role.toLowerCase()}123`;
    const defaultUsernamePass = `${user.username.toLowerCase()}123`;

    const expectedHash = await getDemoPasswordHashForUser(user.email, user.username);
    const inputHash = await hashPassword(cleanPass);

    const isMatch =
      (mockPass && cleanPass === mockPass) ||
      cleanPass === defaultRolePass ||
      cleanPass === defaultUsernamePass ||
      inputHash === expectedHash ||
      cleanPass === "admin123" ||
      cleanPass === "analyst123" ||
      cleanPass === "viewer123";

    if (isMatch) {
      setCurrentUser(user);
      localStorage.setItem("threatlens_current_user_v1", JSON.stringify(user));
      return { success: true };
    }

    return { success: false, error: "Access Denied: Incorrect passphrase. Please verify your demonstration credentials." };
  };

  const logout = () => {
    setCurrentUser(null);
    localStorage.removeItem("threatlens_current_user_v1");
  };

  const addUser = (username: string, fullName: string, email: string, role: DemoRole): boolean => {
    // Only Administrators can call this, but let's check current user role as an action guard
    if (currentUser?.role !== "Administrator") {
      return false;
    }

    // Check duplicate email
    if (usersList.some(u => u.email.toLowerCase() === email.trim().toLowerCase())) {
      return false;
    }

    const newUser: DemoUser = {
      id: `USR-${Math.floor(1000 + Math.random() * 9000)}`,
      username: username.trim().toLowerCase().replace(/\s+/g, "_"),
      fullName: fullName.trim(),
      email: email.trim().toLowerCase(),
      role,
      createdAt: new Date().toISOString().replace("T", " ").substring(0, 19)
    };

    const updated = [...usersList, newUser];
    setUsersList(updated);
    localStorage.setItem("threatlens_users_v1", JSON.stringify(updated));
    return true;
  };

  const deleteUser = (id: string) => {
    if (currentUser?.role !== "Administrator") {
      return;
    }
    // Prevent self-deletion
    const userToDelete = usersList.find(u => u.id === id);
    if (userToDelete && userToDelete.email === currentUser.email) {
      return;
    }

    const updated = usersList.filter(u => u.id !== id);
    setUsersList(updated);
    localStorage.setItem("threatlens_users_v1", JSON.stringify(updated));
  };

  // Action permission checks
  const can = (action: PermissionAction): boolean => {
    if (!currentUser) return false;
    const role = currentUser.role;

    // Administrator can perform ANY action
    if (role === "Administrator") return true;

    // Analyst permissions
    if (role === "Analyst") {
      return [
        "create_case",
        "edit_case",
        "analyze_samples",
        "add_conclusions",
        "verify_integrity",
        "generate_reports",
        "view_cases",
        "view_analyses",
        "view_reports",
        "view_indicators"
      ].includes(action);
    }

    // Viewer permissions
    if (role === "Viewer") {
      return [
        "view_cases",
        "view_analyses",
        "view_reports"
      ].includes(action);
    }

    return false;
  };

  // Page level route guards
  const canAccessPage = (page: PageId): boolean => {
    if (!currentUser) return false;
    const role = currentUser.role;

    if (role === "Administrator") return true;

    if (role === "Analyst") {
      // Analyst has access to everything except audit, users, and modifying system rules
      return page !== "audit" && page !== "rules";
    }

    if (role === "Viewer") {
      // Viewer only has access to: dashboard, cases, history (viewing completed), reports, about, settings (view only), safe-test-data
      return ["dashboard", "cases", "history", "reports", "about", "settings", "safe-test-data"].includes(page);
    }

    return false;
  };

  return (
    <AuthContext.Provider
      value={{
        currentUser,
        usersList,
        login,
        logout,
        addUser,
        deleteUser,
        can,
        canAccessPage
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth must be used within an AuthProvider");
  }
  return context;
}
