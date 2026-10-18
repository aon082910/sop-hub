import { useEffect, useState } from "react";
import { api } from "../api/client";
import { useAuth } from "../auth";

interface Brand {
  companyName: string;
  accent: string;
  theme: "clean" | "bold" | "minimal";
  footerText: string;
  logo: string | null;
  coverPage: boolean;
  toc: boolean;
}

const THEME_LABELS: Record<Brand["theme"], string> = {
  clean: "Clean (accent headings, thin rules)",
  bold: "Bold (filled cover and heading bands)",
  minimal: "Minimal (black and grey)",
};

export default function BrandingSettings() {
  const { workspace } = useAuth();
  const [brand, setBrand] = useState<Brand | null>(null);
  const [typstReady, setTypstReady] = useState(true);
  const [message, setMessage] = useState("");

  useEffect(() => {
    if (!workspace) return;
    api
      .get<{ brand: Brand; typstAvailable: boolean }>(`/workspaces/${workspace.id}/branding`)
      .then((r) => {
        setBrand(r.brand);
        setTypstReady(r.typstAvailable);
      })
      .catch((e) => setMessage(String(e.message)));
  }, [workspace]);

  if (!workspace || !brand) return <div className="card">{message || "Loading branding..."}</div>;

  function update<K extends keyof Brand>(key: K, value: Brand[K]) {
    setBrand((b) => (b ? { ...b, [key]: value } : b));
  }

  async function save() {
    if (!brand || !workspace) return;
    const { logo: _logo, ...settings } = brand; // the logo has its own endpoints
    setMessage("");
    try {
      const r = await api.put<{ brand: Brand }>(`/workspaces/${workspace.id}/branding`, settings);
      setBrand(r.brand);
      setMessage("Saved.");
    } catch (e) {
      setMessage(`Could not save: ${(e as Error).message}`);
    }
  }

  async function uploadLogo(file: File) {
    if (!workspace) return;
    const form = new FormData();
    form.append("logo", file);
    setMessage("");
    try {
      const r = await api.upload<{ brand: Brand }>(`/workspaces/${workspace.id}/branding/logo`, form);
      update("logo", r.brand.logo);
    } catch (e) {
      setMessage(`Could not upload the logo: ${(e as Error).message}`);
    }
  }

  async function removeLogo() {
    if (!workspace) return;
    try {
      await api.del(`/workspaces/${workspace.id}/branding/logo`);
      update("logo", null);
    } catch (e) {
      setMessage(`Could not remove the logo: ${(e as Error).message}`);
    }
  }

  return (
    <div className="card">
      <h2 style={{ marginTop: 0 }}>Branded PDF export</h2>
      <p style={{ color: "var(--muted)", fontSize: 13 }}>
        These settings style the <strong>Export branded PDF</strong> button in the guide editor. The plain
        Export PDF button is unchanged. Only the workspace owner can change them.
      </p>
      {!typstReady && (
        <p style={{ color: "#b45309", fontSize: 13 }}>
          Typst is not installed in this container, so branded export is unavailable until the image is updated.
        </p>
      )}

      <label>Company or brand name</label>
      <input value={brand.companyName} maxLength={80} onChange={(e) => update("companyName", e.target.value)} />

      <label>Accent colour</label>
      <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 12 }}>
        <input
          type="color"
          value={brand.accent}
          onChange={(e) => update("accent", e.target.value)}
          style={{ width: 48, padding: 2, marginBottom: 0 }}
        />
        <input
          value={brand.accent}
          onChange={(e) => update("accent", e.target.value)}
          style={{ marginBottom: 0, maxWidth: 140 }}
        />
      </div>

      <label>Theme</label>
      <select value={brand.theme} onChange={(e) => update("theme", e.target.value as Brand["theme"])}>
        {Object.entries(THEME_LABELS).map(([value, label]) => (
          <option key={value} value={value}>
            {label}
          </option>
        ))}
      </select>

      <label>Footer text</label>
      <input value={brand.footerText} maxLength={120} onChange={(e) => update("footerText", e.target.value)} />

      <label style={{ display: "block" }}>
        <input
          type="checkbox"
          checked={brand.coverPage}
          onChange={(e) => update("coverPage", e.target.checked)}
          style={{ width: "auto", marginRight: 8 }}
        />
        Cover page
      </label>
      <label style={{ display: "block", marginBottom: 12 }}>
        <input
          type="checkbox"
          checked={brand.toc}
          onChange={(e) => update("toc", e.target.checked)}
          style={{ width: "auto", marginRight: 8 }}
        />
        Table of contents
      </label>

      <label>Logo (PNG, JPG or SVG, up to 2 MB)</label>
      {brand.logo && (
        <div style={{ marginBottom: 8 }}>
          <img
            src={`${api.base}/uploads/${brand.logo}`}
            alt="Current logo"
            style={{ maxHeight: 48, background: "#fff", border: "1px solid var(--border)", borderRadius: 4, padding: 4 }}
          />{" "}
          <button className="btn secondary" onClick={removeLogo}>
            Remove logo
          </button>
        </div>
      )}
      <input
        type="file"
        accept=".png,.jpg,.jpeg,.svg"
        onChange={(e) => e.target.files?.[0] && uploadLogo(e.target.files[0])}
      />

      <button className="btn" onClick={save}>
        Save branding
      </button>{" "}
      <span style={{ fontSize: 13, color: "var(--muted)" }}>{message}</span>
    </div>
  );
}
