import React, { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Shield, Lock, Mail, User as UserIcon, AlertCircle, ArrowRight } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { getApiErrorMessage } from "../services/api";

export const AuthPage: React.FC<{ mode: "login" | "register" }> = ({ mode }) => {
  const { login, register } = useAuth();
  const navigate = useNavigate();

  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const isRegister = mode === "register";

  useEffect(() => {
    setError(null);
  }, [mode]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (isRegister) {
      if (username.trim().length < 3) {
        setError("Username must be at least 3 characters.");
        return;
      }
      if (!email.includes("@")) {
        setError("Please enter a valid email address.");
        return;
      }
      if (password.length < 8) {
        setError("Password must be at least 8 characters long.");
        return;
      }
      if (password !== confirmPassword) {
        setError("Passwords do not match.");
        return;
      }
    } else if (!username.trim() || !password) {
      setError("Please enter your username/email and password.");
      return;
    }

    setSubmitting(true);
    try {
      if (isRegister) {
        await register(username.trim(), email.trim(), password);
      } else {
        await login(username.trim(), password);
      }
      navigate("/");
    } catch (err) {
      setError(getApiErrorMessage(err, isRegister ? "Registration failed." : "Invalid credentials."));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-canvas flex flex-col justify-center items-center p-5">
      <div className="w-full max-w-md">
        {/* Branding */}
        <div className="flex flex-col items-center text-center mb-8">
          <div className="w-12 h-12 rounded-xl bg-accent/15 border border-accent/30 flex items-center justify-center text-accent mb-4">
            <Shield className="w-6 h-6" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-100">VulnScope</h1>
          <p className="text-sm text-slate-400 mt-1">
            Authorized Web Application Vulnerability Assessment Platform
          </p>
        </div>

        {/* Form card */}
        <div className="panel p-7 shadow-2xl">
          <h2 className="text-lg font-semibold text-slate-100 mb-1">
            {isRegister ? "Create an analyst account" : "Sign in to VulnScope"}
          </h2>
          <p className="text-xs text-slate-400 mb-6">
            {isRegister
              ? "Register to run authorized assessments and manage private scan history."
              : "Enter your credentials to access your security assessment workspace."}
          </p>

          {error && (
            <div className="mb-5 flex items-start gap-2.5 rounded-md border border-red-500/35 bg-red-500/10 px-3.5 py-2.5 text-sm text-red-300">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-red-400" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label
                htmlFor="auth-username"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                {isRegister ? "Username" : "Username or Email"}
              </label>
              <div className="relative">
                <UserIcon className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  id="auth-username"
                  type="text"
                  autoComplete="username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder={isRegister ? "sec_analyst" : "sec_analyst or analyst@example.com"}
                  className="input-field pl-9"
                  required
                />
              </div>
            </div>

            {isRegister && (
              <div>
                <label
                  htmlFor="auth-email"
                  className="block text-xs font-medium text-slate-300 mb-1.5"
                >
                  Email Address
                </label>
                <div className="relative">
                  <Mail className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    id="auth-email"
                    type="email"
                    autoComplete="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="analyst@example.com"
                    className="input-field pl-9"
                    required
                  />
                </div>
              </div>
            )}

            <div>
              <label
                htmlFor="auth-password"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                Password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  id="auth-password"
                  type="password"
                  autoComplete={isRegister ? "new-password" : "current-password"}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={isRegister ? "Minimum 8 characters" : "Enter your password"}
                  className="input-field pl-9"
                  required
                />
              </div>
            </div>

            {isRegister && (
              <div>
                <label
                  htmlFor="auth-confirm-password"
                  className="block text-xs font-medium text-slate-300 mb-1.5"
                >
                  Confirm Password
                </label>
                <div className="relative">
                  <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    id="auth-confirm-password"
                    type="password"
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="Re-enter password"
                    className="input-field pl-9"
                    required
                  />
                </div>
              </div>
            )}

            <button
              type="submit"
              id="btn-auth-submit"
              disabled={submitting}
              className="btn-primary w-full mt-2"
            >
              <span>{submitting ? "Please wait..." : isRegister ? "Create Account" : "Sign In"}</span>
              {!submitting && <ArrowRight className="w-4 h-4" />}
            </button>
          </form>

          <div className="mt-6 pt-5 border-t border-border text-center text-xs text-slate-400">
            {isRegister ? (
              <>
                Already have an account?{" "}
                <Link to="/login" className="text-accent hover:text-accent-hover font-medium">
                  Sign in
                </Link>
              </>
            ) : (
              <>
                New to VulnScope?{" "}
                <Link to="/register" className="text-accent hover:text-accent-hover font-medium">
                  Create an account
                </Link>
              </>
            )}
          </div>
        </div>

        <p className="text-center text-[11px] text-slate-500 mt-6">
          Use VulnScope exclusively against systems you own or have explicit written authorization to assess.
        </p>
      </div>
    </div>
  );
};
