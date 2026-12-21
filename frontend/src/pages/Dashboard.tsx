import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api/client";
import { useAuth } from "../auth";

interface Guide {
  id: string;
  title: string;
  status: string;
  updated_at: string;
  folder_id: string | null;
}
interface Folder {
  id: string;
  name: string;
}

const UNFILED = "unfiled";

export default function Dashboard() {
  const { workspace } = useAuth();
  const navigate = useNavigate();
  const [folders, setFolders] = useState<Folder[]>([]);
  const [activeFolder, setActiveFolder] = useState<string | null>(null); // null = All, UNFILED, or a folder id
  const [guides, setGuides] = useState<Guide[]>([]);
  const [loading, setLoading] = useState(true);

  async function loadFolders() {
    if (!workspace) return;
    const res = await api.get<{ folders: Folder[] }>(`/folders?workspaceId=${workspace.id}`);
    setFolders(res.folders);
  }

  async function loadGuides() {
    if (!workspace) return;
    setLoading(true);
    const query = activeFolder ? `&folderId=${activeFolder}` : "";
    const res = await api.get<{ guides: Guide[] }>(`/guides?workspaceId=${workspace.id}${query}`);
    setGuides(res.guides);
    setLoading(false);
  }

  useEffect(() => {
    loadFolders();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [workspace]);

  useEffect(() => {
    loadGuides();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [workspace, activeFolder]);

  async function createGuide() {
    if (!workspace) return;
    const res = await api.post<{ guide: Guide }>("/guides", { workspaceId: workspace.id, title: "Untitled Guide" });
    if (activeFolder && activeFolder !== UNFILED) {
      await api.patch(`/guides/${res.guide.id}`, { folderId: activeFolder });
    }
    navigate(`/guides/${res.guide.id}`);
  }

  async function removeGuide(id: string) {
    if (!confirm("Delete this guide?")) return;
    await api.del(`/guides/${id}`);
    setGuides((g) => g.filter((x) => x.id !== id));
  }

  async function moveGuide(guideId: string, folderId: string) {
    const patch = { folderId: folderId === UNFILED ? null : folderId };
    await api.patch(`/guides/${guideId}`, patch);
    if (activeFolder) {
      setGuides((g) => g.filter((x) => x.id !== guideId));
    } else {
      setGuides((g) => g.map((x) => (x.id === guideId ? { ...x, folder_id: patch.folderId } : x)));
    }
  }

  async function createFolder() {
    if (!workspace) return;
    const name = prompt("Folder name?");
    if (!name) return;
    const res = await api.post<{ folder: Folder }>("/folders", { workspaceId: workspace.id, name });
    setFolders((f) => [...f, res.folder].sort((a, b) => a.name.localeCompare(b.name)));
  }

  async function renameFolder(folder: Folder) {
    const name = prompt("Rename folder", folder.name);
    if (!name || name === folder.name) return;
    const res = await api.patch<{ folder: Folder }>(`/folders/${folder.id}`, { name });
    setFolders((f) => f.map((x) => (x.id === folder.id ? res.folder : x)));
  }

  async function removeFolder(folder: Folder) {
    if (!confirm(`Delete folder "${folder.name}"? Guides inside become unfiled.`)) return;
    await api.del(`/folders/${folder.id}`);
    setFolders((f) => f.filter((x) => x.id !== folder.id));
    if (activeFolder === folder.id) setActiveFolder(null);
  }

  return (
    <div className="guides">
      <div className="folders">
        <div className="head">
          <strong>Folders</strong>
          <button className="btn quiet" onClick={createFolder} title="New folder" aria-label="New folder">
            +
          </button>
        </div>
        <div className={`folder${activeFolder === null ? " active" : ""}`}>
          <button className="name" onClick={() => setActiveFolder(null)}>
            All guides
          </button>
        </div>
        <div className={`folder${activeFolder === UNFILED ? " active" : ""}`}>
          <button className="name" onClick={() => setActiveFolder(UNFILED)}>
            Unfiled
          </button>
        </div>
        {folders.map((f) => (
          <div key={f.id} className={`folder${activeFolder === f.id ? " active" : ""}`}>
            <button className="name" onClick={() => setActiveFolder(f.id)}>
              {f.name}
            </button>
            <button className="btn quiet" onClick={() => renameFolder(f)} title="Rename" aria-label={`Rename ${f.name}`}>
              ✎
            </button>
            <button className="btn quiet danger" onClick={() => removeFolder(f)} title="Delete" aria-label={`Delete ${f.name}`}>
              ×
            </button>
          </div>
        ))}
      </div>

      <div className="guide-list">
        <div className="toolbar">
          <h1 style={{ flex: 1, margin: 0 }}>Guides</h1>
          <button className="btn" onClick={createGuide}>
            + New guide
          </button>
        </div>

        {loading && <p className="muted">Loading...</p>}
        {!loading && guides.length === 0 && (
          <div className="empty">
            No guides here yet. Create one manually, or capture a workflow with the SOP-Hub browser extension.
          </div>
        )}
        {guides.map((g) => (
          <div className="guide-list-item guide-row" key={g.id}>
            <div>
              <a href="#" onClick={(e) => (e.preventDefault(), navigate(`/guides/${g.id}`))}>
                {g.title}
              </a>
              <div className="meta">
                <span className={`badge ${g.status}`}>{g.status}</span>
                Changed {new Date(g.updated_at).toLocaleDateString()}
              </div>
            </div>
            <div className="side">
              <select
                value={g.folder_id ?? UNFILED}
                onChange={(e) => moveGuide(g.id, e.target.value)}
                title="Move to folder"
                aria-label={`Folder of ${g.title}`}
              >
                <option value={UNFILED}>Unfiled</option>
                {folders.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.name}
                  </option>
                ))}
              </select>
              <button className="btn quiet danger" onClick={() => removeGuide(g.id)}>
                Delete
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
