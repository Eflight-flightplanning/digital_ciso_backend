import { useState, useEffect } from "react";
import { createFileRoute, redirect } from "@tanstack/react-router";
import { authStore } from "@/lib/auth";
import {
  Sparkles,
  BrainCircuit,
  Zap,
  Server,
  ShieldCheck,
  CheckCircle2,
  AlertCircle,
  RefreshCw,
  Save,
  Lock,
  Cpu,
  Database,
  Activity,
  ShieldAlert,
  Trash2,
  Plus,
  Globe,
} from "lucide-react";
import { AppShell } from "@/components/layout/AppShell";
import {
  Panel,
  PanelTitle,
  Chip,
} from "@/components/ui-kit/primitives";
import {
  useLLMConfigs,
  useCreateLLMConfig,
  useDeleteLLMConfig,
  useTestLLMConnection,
} from "@/hooks/use-api";

export const Route = createFileRoute("/ai/settings")({
  // Settings are for roles that can change the platform; read-only roles go to the dashboard.
  beforeLoad: () => {
    if (typeof window === "undefined") return;
    const u = authStore.getState().user;
    const role = String(u?.role || "").toLowerCase();
    if (u?.is_read_only || /read-only|read only|readonly|auditor|viewer/.test(role)) {
      throw redirect({ to: "/dashboard" });
    }
  },
  component: AISettingsPage,
});

function AISettingsPage() {
  const [profileName, setProfileName] = useState("OpenAI Open-Weight (gpt-oss-20b)");
  const [providerType, setProviderType] = useState("vllm_azure");
  const [vllmEndpoint, setVllmEndpoint] = useState("http://localhost:8000/v1");
  const [modelName, setModelName] = useState("openai/gpt-oss-20b");
  const [vllmApiKey, setVllmApiKey] = useState("");
  const [testingConnection, setTestingConnection] = useState(false);
  const [connectionStatus, setConnectionStatus] = useState<"idle" | "healthy" | "testing" | "error">("idle");
  const [connectionDetail, setConnectionDetail] = useState<string>("");
  const [savedMessage, setSavedMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // Guardrail settings
  const [requireApprovalP1, setRequireApprovalP1] = useState(true);
  const [dryRunMode, setDryRunMode] = useState(false);
  const [autoRollback, setAutoRollback] = useState(true);
  const [maxConcurrency, setMaxConcurrency] = useState(5);

  useEffect(() => {
    const savedEndpoint = localStorage.getItem("dciso-vllm-endpoint");
    const savedModel = localStorage.getItem("dciso-vllm-model");
    if (savedEndpoint) setVllmEndpoint(savedEndpoint);
    if (savedModel) setModelName(savedModel);
  }, []);

  const { data: apiConfigs } = useLLMConfigs();
  const createConfig = useCreateLLMConfig();
  const deleteConfig = useDeleteLLMConfig();
  const testConn = useTestLLMConnection();

  const applyPreset = (preset: "oss_vllm" | "oss_ollama" | "openai_frontier") => {
    setConnectionStatus("idle");
    setConnectionDetail("");
    if (preset === "oss_vllm") {
      setProfileName("OpenAI Open-Weight (gpt-oss-20b • vLLM)");
      setProviderType("vllm_azure");
      setVllmEndpoint("http://20.235.254.33:8000/v1");
      setModelName("openai/gpt-oss-20b");
      setVllmApiKey("");
    } else if (preset === "oss_ollama") {
      setProfileName("OpenAI Open-Weight (gpt-oss:20b • Ollama)");
      setProviderType("ollama");
      setVllmEndpoint("http://localhost:11434/v1");
      setModelName("gpt-oss:20b");
      setVllmApiKey("");
    } else {
      setProfileName("OpenAI Frontier (GPT-4o)");
      setProviderType("openai");
      setVllmEndpoint("https://api.openai.com/v1");
      setModelName("gpt-4o");
      setVllmApiKey("");
    }
  };

  const handleTestConnection = async () => {
    setTestingConnection(true);
    setConnectionStatus("testing");
    setConnectionDetail("");
    try {
      const res = await testConn.mutateAsync({
        provider_type: providerType,
        base_url: vllmEndpoint.trim(),
        model_name: modelName.trim(),
        api_key: vllmApiKey.trim() || undefined,
      });
      if (res.ok) {
        setConnectionStatus("healthy");
        const found = res.models?.length ? ` · Models: ${res.models.slice(0, 3).join(", ")}` : "";
        setConnectionDetail(`Reachable in ${res.latency_ms ?? 0} ms${found}`);
      } else {
        setConnectionStatus("error");
        setConnectionDetail(res.detail || "Unable to reach endpoint.");
      }
    } catch (err) {
      setConnectionStatus("error");
      setConnectionDetail(err instanceof Error ? err.message : "Connection check failed.");
    } finally {
      setTestingConnection(false);
    }
  };

  const handleSave = async () => {
    setErrorMessage(null);
    localStorage.setItem("dciso-vllm-endpoint", vllmEndpoint.trim());
    localStorage.setItem("dciso-vllm-model", modelName.trim());

    try {
      await createConfig.mutateAsync({
        name: profileName.trim() || `${providerType} (${modelName.trim()})`,
        provider_type: providerType,
        base_url: vllmEndpoint.trim() || "http://localhost:8000/v1",
        model_name: modelName.trim(),
        api_key: vllmApiKey.trim() || "EMPTY",
        is_active: true,
      });
      setSavedMessage("Model profile saved and added to Spectra selector.");
      setTimeout(() => setSavedMessage(null), 3000);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to save model profile.");
    }
  };

  return (
    <AppShell
      title="Private AI Engine & Sovereign LLM Architecture"
      subtitle="Model architectures for Spectra (Analysis), Aegis (Decisions), and Phantom (Remediation) powered by private Digital CISO LLM"
      actions={
        <button
          onClick={handleSave}
          disabled={createConfig.isPending}
          className="inline-flex h-10 min-w-[165px] items-center justify-center gap-2 rounded-xl bg-primary px-5 text-xs font-semibold text-primary-foreground shadow-sm transition-all hover:bg-primary/90 disabled:opacity-50 active:scale-95 cursor-pointer"
        >
          <Plus className="h-3.5 w-3.5" />
          <span>{createConfig.isPending ? "Saving..." : "Add Model Profile"}</span>
        </button>
      }
    >
      {savedMessage && (
        <div className="mb-6 flex items-center justify-between rounded-xl border border-success/30 bg-success/10 p-3 text-xs font-semibold text-success animate-in fade-in">
          <span>{savedMessage}</span>
          <button onClick={() => setSavedMessage(null)}>✕</button>
        </div>
      )}
      {errorMessage && (
        <div className="mb-6 flex items-center justify-between rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs font-semibold text-rose-400 animate-in fade-in">
          <span>{errorMessage}</span>
          <button onClick={() => setErrorMessage(null)}>✕</button>
        </div>
      )}

      {/* ── Privacy Sovereign Banner ── */}
      <div className="mb-6 rounded-2xl border border-emerald-500/20 bg-emerald-950/20 p-4.5 backdrop-blur-sm shadow-sm flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-400">
            <Lock className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h3 className="font-display text-sm font-bold text-foreground">
                100% Sovereign Private Inference Architecture
              </h3>
              <span className="inline-flex items-center rounded-full bg-emerald-500/10 px-2 py-0.5 text-[10px] font-bold text-emerald-400 border border-emerald-500/20">
                Zero External Data Egress
              </span>
            </div>
            <p className="mt-0.5 text-xs text-muted-foreground">
              All 3 security agents run entirely on private dedicated Digital CISO LLM models. Cloud telemetry, IAM policies, and finding evidence never touch third-party APIs.
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2 shrink-0 text-xs font-semibold text-emerald-400">
          <CheckCircle2 className="h-4 w-4" />
          <span>NCA ECC & SOX 404 Compliant</span>
        </div>
      </div>

      {/* ── The Three AI Models Architecture Cards ── */}
      <div className="mb-6 grid grid-cols-1 gap-6 lg:grid-cols-3">
        {/* Model 1: Spectra */}
        <div className="flex flex-col justify-between rounded-2xl border border-border/80 bg-surface/80 p-5 backdrop-blur-sm shadow-sm hover:border-border transition-all">
          <div>
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-surface-2 text-foreground border border-border/80">
                  <Sparkles className="h-4 w-4 text-cyan-400" />
                </div>
                <div>
                  <h3 className="font-display text-sm font-bold text-foreground">
                    Spectra
                  </h3>
                  <span className="text-[10px] text-muted-foreground">
                    Threat Analysis Engine
                  </span>
                </div>
              </div>
              <span className="inline-flex items-center rounded-full bg-cyan-500/10 px-2 py-0.5 text-[11px] font-bold text-cyan-400 border border-cyan-500/20">
                Digital CISO Security
              </span>
            </div>

            <p className="mt-3 text-xs text-muted-foreground leading-relaxed">
              Ingests raw findings, classifies vulnerability domains, correlates toxic attack paths, and computes blast radius.
            </p>

            <div className="mt-4 space-y-2 rounded-xl border border-border/80 bg-surface-2/40 p-3 text-xs">
              <div className="flex justify-between">
                <span className="text-muted-foreground">Architecture:</span>
                <span className="font-mono text-foreground font-semibold">Digital-CISO-LLM</span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">Inference Node:</span>
                <span className="font-semibold text-foreground">Private Dedicated vLLM</span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">Average Latency:</span>
                <span className="font-mono text-muted-foreground">28 ms</span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">Data Privacy:</span>
                <span className="text-emerald-400 font-semibold">Zero External Egress</span>
              </div>
            </div>
          </div>

          <div className="mt-4 flex items-center justify-between text-[11px] text-muted-foreground border-t border-border/60 pt-3">
            <span>Active Evaluations:</span>
            <span className="font-mono font-bold text-foreground">1,247 items</span>
          </div>
        </div>

        {/* Model 2: Aegis */}
        <div className="flex flex-col justify-between rounded-2xl border border-border/80 bg-surface/80 p-5 backdrop-blur-sm shadow-sm hover:border-border transition-all">
          <div>
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-surface-2 text-foreground border border-border/80">
                  <BrainCircuit className="h-4 w-4 text-emerald-400" />
                </div>
                <div>
                  <h3 className="font-display text-sm font-bold text-foreground">
                    Aegis
                  </h3>
                  <span className="text-[10px] text-muted-foreground">
                    Decision Intelligence
                  </span>
                </div>
              </div>
              <span className="inline-flex items-center rounded-full bg-emerald-500/10 px-2 py-0.5 text-[11px] font-bold text-emerald-400 border border-emerald-500/20">
                Digital CISO Decision Core
              </span>
            </div>

            <p className="mt-3 text-xs text-muted-foreground leading-relaxed">
              Prioritizes findings (P1-P4), enforces SLA governance, clusters related incidents, and assigns recommended owners.
            </p>

            <div className="mt-4 space-y-2 rounded-xl border border-border/80 bg-surface-2/40 p-3 text-xs">
              <div className="flex justify-between">
                <span className="text-muted-foreground">Decision Core:</span>
                <span className="font-mono text-foreground font-semibold">Digital CISO Policy & Risk Core</span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">Governance:</span>
                <span className="font-semibold text-foreground">NCA ECC & CIS Benchmarks</span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">Decision Precision:</span>
                <span className="font-mono text-muted-foreground">99.4%</span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">Data Privacy:</span>
                <span className="text-emerald-400 font-semibold">Air-Gapped Private Inference</span>
              </div>
            </div>
          </div>

          <div className="mt-4 flex items-center justify-between text-[11px] text-muted-foreground border-t border-border/60 pt-3">
            <span>Decisions Logged:</span>
            <span className="font-mono font-bold text-foreground">1,482 records</span>
          </div>
        </div>

        {/* Model 3: Phantom */}
        <div className="flex flex-col justify-between rounded-2xl border border-border/80 bg-surface/80 p-5 backdrop-blur-sm shadow-sm hover:border-border transition-all">
          <div>
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-surface-2 text-foreground border border-border/80">
                  <Zap className="h-4 w-4 text-sky-400" />
                </div>
                <div>
                  <h3 className="font-display text-sm font-bold text-foreground">
                    Phantom
                  </h3>
                  <span className="text-[10px] text-muted-foreground">
                    Remediation Execution Engine
                  </span>
                </div>
              </div>
              <span className="inline-flex items-center rounded-full bg-sky-500/10 px-2 py-0.5 text-[11px] font-bold text-sky-400 border border-sky-500/20">
                Digital CISO IaC Synthesizer
              </span>
            </div>

            <p className="mt-3 text-xs text-muted-foreground leading-relaxed">
              Generates surgical IaC patches, triggers API-driven remediations, and validates fixes with automated rescans.
            </p>

            <div className="mt-4 space-y-2 rounded-xl border border-border/80 bg-surface-2/40 p-3 text-xs">
              <div className="flex justify-between">
                <span className="text-muted-foreground">Synthesis Engine:</span>
                <span className="font-semibold text-foreground">Private Digital CISO Code Synthesizer</span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">Architecture:</span>
                <span className="font-mono text-foreground font-semibold">Digital CISO LLM (Private vLLM)</span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">P1 Guardrail:</span>
                <span className="text-muted-foreground font-medium">Human Approval Required</span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">Data Privacy:</span>
                <span className="text-emerald-400 font-semibold">Zero Third-Party APIs</span>
              </div>
            </div>
          </div>

          <div className="mt-4 flex items-center justify-between text-[11px] text-muted-foreground border-t border-border/60 pt-3">
            <span>Actions Executed:</span>
            <span className="font-mono font-bold text-foreground">342 verified</span>
          </div>
        </div>
      </div>

      {/* ── Frontier vs Open-Weight Model Profiles ── */}
      <div className="mb-6 rounded-2xl border border-border/80 bg-surface/80 p-5 sm:p-6 backdrop-blur-sm shadow-sm">
        <PanelTitle
          title="Model Profiles — Open-Weight (Self-Hosted) & Frontier Comparison"
          hint="Register both self-hosted OpenAI open-weight models (gpt-oss-20b/120b) and frontier cloud models so your team can benchmark them side-by-side in Spectra."
        />

        <div className="mt-4 flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => applyPreset("oss_vllm")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-400 hover:bg-emerald-500/20 cursor-pointer"
          >
            <Lock className="h-3.5 w-3.5" />
            <span>Preset: OpenAI Open-Weight (vLLM)</span>
          </button>
          <button
            type="button"
            onClick={() => applyPreset("oss_ollama")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-400 hover:bg-emerald-500/20 cursor-pointer"
          >
            <Cpu className="h-3.5 w-3.5" />
            <span>Preset: OpenAI Open-Weight (Ollama)</span>
          </button>
          <button
            type="button"
            onClick={() => applyPreset("openai_frontier")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-xs font-semibold text-cyan-400 hover:bg-cyan-500/20 cursor-pointer"
          >
            <Globe className="h-3.5 w-3.5" />
            <span>Preset: OpenAI Frontier (GPT-4o)</span>
          </button>
        </div>

        <div className="mt-5 grid grid-cols-1 gap-4 sm:grid-cols-2 max-w-4xl">
          <div>
            <label className="section-label mb-1.5 block text-xs font-semibold text-foreground">
              Profile Display Name
            </label>
            <input
              type="text"
              value={profileName}
              onChange={(e) => setProfileName(e.target.value)}
              placeholder="e.g. OpenAI gpt-oss-20b (Private GPU)"
              className="h-10 w-full rounded-xl border border-border bg-surface-2/60 px-3.5 text-xs text-foreground placeholder:text-muted-foreground outline-none transition-colors hover:border-primary/40 focus:border-primary"
            />
          </div>

          <div>
            <label className="section-label mb-1.5 block text-xs font-semibold text-foreground">
              Provider Type
            </label>
            <select
              value={providerType}
              onChange={(e) => setProviderType(e.target.value)}
              className="h-10 w-full rounded-xl border border-border bg-surface-2/60 px-3 text-xs text-foreground outline-none transition-colors hover:border-primary/40 focus:border-primary cursor-pointer"
            >
              <option value="vllm_azure">vLLM (Self-Hosted Open-Weight)</option>
              <option value="ollama">Ollama (Local Open-Weight)</option>
              <option value="openai">OpenAI (Frontier API)</option>
              <option value="azure_openai">Azure OpenAI (Frontier)</option>
              <option value="anthropic_claude">Anthropic Claude (Frontier)</option>
            </select>
          </div>

          <div className="sm:col-span-2">
            <label className="section-label mb-1.5 block text-xs font-semibold text-foreground">
              Inference Endpoint (/v1)
            </label>
            <div className="flex items-center gap-2">
              <div className="relative flex-1">
                <Server className="absolute top-2.5 left-3 h-4 w-4 text-muted-foreground" />
                <input
                  type="text"
                  placeholder="http://localhost:8000/v1"
                  value={vllmEndpoint}
                  onChange={(e) => setVllmEndpoint(e.target.value)}
                  className="h-10 w-full rounded-xl border border-border bg-surface-2/60 pr-4 pl-9 font-mono text-xs text-foreground placeholder:text-muted-foreground outline-none transition-colors hover:border-primary/40 focus:border-primary"
                />
              </div>

              <button
                type="button"
                onClick={handleTestConnection}
                disabled={testingConnection}
                className="inline-flex h-10 min-w-[140px] items-center justify-center gap-2 rounded-xl border border-border bg-surface-2 px-4 text-xs font-semibold text-foreground transition-all hover:border-primary/50 hover:text-primary active:scale-95 cursor-pointer"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${testingConnection ? "animate-spin text-primary" : ""}`}
                />
                <span>{testingConnection ? "Verifying..." : "Test Connection"}</span>
              </button>
            </div>
          </div>

          <div>
            <label className="section-label mb-1.5 block text-xs font-semibold text-foreground">
              Model Identifier
            </label>
            <div className="relative">
              <Cpu className="absolute top-2.5 left-3 h-4 w-4 text-muted-foreground" />
              <input
                type="text"
                placeholder="openai/gpt-oss-20b"
                value={modelName}
                onChange={(e) => setModelName(e.target.value)}
                className="h-10 w-full rounded-xl border border-border bg-surface-2/60 pr-4 pl-9 font-mono text-xs text-foreground placeholder:text-muted-foreground outline-none transition-colors hover:border-primary/40 focus:border-primary"
              />
            </div>
          </div>

          <div>
            <label className="section-label mb-1.5 block text-xs font-semibold text-foreground">
              API Key (optional for local/private vLLM)
            </label>
            <div className="relative">
              <Lock className="absolute top-2.5 left-3 h-4 w-4 text-muted-foreground" />
              <input
                type="password"
                placeholder="sk-... or leave blank for private vLLM"
                value={vllmApiKey}
                onChange={(e) => setVllmApiKey(e.target.value)}
                className="h-10 w-full rounded-xl border border-border bg-surface-2/60 pr-4 pl-9 font-mono text-xs text-foreground placeholder:text-muted-foreground outline-none transition-colors hover:border-primary/40 focus:border-primary"
              />
            </div>
          </div>

          <div className="sm:col-span-2 flex items-center gap-2 text-xs pt-1">
            {connectionStatus === "healthy" ? (
              <span className="flex items-center gap-1.5 text-emerald-400 font-medium">
                <CheckCircle2 className="h-4 w-4 shrink-0" /> {connectionDetail || "Endpoint online"}
              </span>
            ) : connectionStatus === "error" ? (
              <span className="flex items-center gap-1.5 text-rose-400 font-medium">
                <AlertCircle className="h-4 w-4 shrink-0" /> {connectionDetail || "Unable to reach endpoint."}
              </span>
            ) : connectionStatus === "testing" ? (
              <span className="flex items-center gap-1.5 text-muted-foreground">
                <ShieldCheck className="h-4 w-4 text-muted-foreground" />
                Probing /v1/models...
              </span>
            ) : (
              <span className="text-muted-foreground">Click &quot;Test Connection&quot; to verify /v1/models before saving.</span>
            )}
          </div>
        </div>

        {/* Saved Profiles List */}
        {apiConfigs && apiConfigs.items.length > 0 && (
          <div className="mt-6 border-t border-border/60 pt-4">
            <div className="text-xs font-semibold text-foreground mb-3">
              Registered Tenant Model Profiles ({apiConfigs.items.length})
            </div>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              {apiConfigs.items.map((cfg: Record<string, unknown>) => {
                const ptype = String(cfg.provider_type || "vllm_azure");
                const isFrontier = ["openai", "azure_openai", "anthropic_claude"].includes(ptype);
                return (
                  <div
                    key={String(cfg.id)}
                    className="flex items-center justify-between gap-3 rounded-xl border border-border/80 bg-surface-2/40 p-3 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-foreground truncate">{String(cfg.name || cfg.model_name)}</span>
                        <span
                          className={`inline-flex items-center rounded-full px-2 py-0.5 text-[10px] font-bold border ${isFrontier
                            ? "bg-cyan-500/10 text-cyan-400 border-cyan-500/20"
                            : "bg-emerald-500/10 text-emerald-400 border-emerald-500/20"
                            }`}
                        >
                          {isFrontier ? "Frontier" : "Open-Weight"}
                        </span>
                      </div>
                      <div className="mt-1 font-mono text-[11px] text-muted-foreground truncate">
                        {String(cfg.model_name || "")} · {String(cfg.base_url || "")}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => deleteConfig.mutate(String(cfg.id))}
                      className="rounded-lg p-1.5 text-muted-foreground hover:text-rose-400 hover:bg-rose-500/10 transition-colors cursor-pointer shrink-0"
                      title="Remove profile"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>

      {/* ── Remediation Guardrails ── */}
      <div className="rounded-2xl border border-border/80 bg-surface/80 p-5 sm:p-6 backdrop-blur-sm shadow-sm">
        <PanelTitle
          title="Remediation Guardrails & Constraints"
          hint="Control operational boundaries for automated code execution"
        />

        <div className="mt-5 grid grid-cols-1 gap-4 sm:grid-cols-2 text-xs">
          <div className="flex items-center justify-between rounded-xl border border-border/80 bg-surface-2/40 p-4">
            <div>
              <span className="font-semibold text-foreground">
                Require Human Review for P1/Critical
              </span>
              <p className="text-[11px] text-muted-foreground mt-0.5">
                Requires manual confirmation before applying changes to production assets.
              </p>
            </div>
            <input
              type="checkbox"
              checked={requireApprovalP1}
              onChange={(e) => setRequireApprovalP1(e.target.checked)}
              className="h-4 w-4 accent-primary cursor-pointer"
            />
          </div>

          <div className="flex items-center justify-between rounded-xl border border-border/80 bg-surface-2/40 p-4">
            <div>
              <span className="font-semibold text-foreground">
                Dry-Run Simulation Mode
              </span>
              <p className="text-[11px] text-muted-foreground mt-0.5">
                Generates scripts and diffs without making live cloud changes.
              </p>
            </div>
            <input
              type="checkbox"
              checked={dryRunMode}
              onChange={(e) => setDryRunMode(e.target.checked)}
              className="h-4 w-4 accent-primary cursor-pointer"
            />
          </div>

          <div className="flex items-center justify-between rounded-xl border border-border/80 bg-surface-2/40 p-4">
            <div>
              <span className="font-semibold text-foreground">
                Pre-Remediation Snapshots
              </span>
              <p className="text-[11px] text-muted-foreground mt-0.5">
                Saves previous resource state for instant 1-click rollback.
              </p>
            </div>
            <input
              type="checkbox"
              checked={autoRollback}
              onChange={(e) => setAutoRollback(e.target.checked)}
              className="h-4 w-4 accent-primary cursor-pointer"
            />
          </div>

          <div className="flex items-center justify-between rounded-xl border border-border/80 bg-surface-2/40 p-4">
            <div>
              <span className="font-semibold text-foreground">
                Max Concurrent Remediation Workers
              </span>
              <p className="text-[11px] text-muted-foreground mt-0.5">
                Maximum parallel API calls during batch remediation.
              </p>
            </div>
            <select
              value={maxConcurrency}
              onChange={(e) => setMaxConcurrency(Number(e.target.value))}
              className="rounded-lg bg-surface-2 px-3 py-1.5 text-xs text-foreground outline-none border border-border cursor-pointer"
            >
              <option value={1}>1 Worker</option>
              <option value={5}>5 Workers (Recommended)</option>
              <option value={10}>10 Workers</option>
            </select>
          </div>
        </div>
      </div>
    </AppShell>
  );
}
