import { useState } from "react";
import { DataTable, ErrorBanner, Field, KeyValue, Modal, Notice, PageHeader, Panel, Select, StatusBadge, Tabs, Time } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { formatDateTime } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";
import type { EnrollmentToken, Role, RuntimeSetting, SettingsResponse, User } from "../lib/types";

type Tab = "platform" | "enrollment" | "users" | "demo";

export function SettingsPage() {
  const { can } = useAuth();
  const tabs: [Tab, string][] = [["platform", "Platform"]];
  if (can("endpoint:manage")) tabs.push(["enrollment", "Agent enrollment"]);
  if (can("user:manage")) tabs.push(["users", "Users"]);
  if (can("demo:manage")) tabs.push(["demo", "Demo lab"]);
  const [tab, setTab] = useState<Tab>("platform");
  return (
    <div>
      <PageHeader title="Settings" />
      <Tabs tabs={tabs} active={tab} onChange={setTab} />
      {tab === "platform" && <PlatformSettings />}
      {tab === "enrollment" && <Enrollment />}
      {tab === "users" && <Users />}
      {tab === "demo" && <DemoLab />}
    </div>
  );
}

function PlatformSettings() {
  const { can } = useAuth();
  const settings = useApi<SettingsResponse>("/settings");
  const action = useAction();
  const [draft, setDraft] = useState<Record<string, unknown>>({});
  const editable = can("settings:manage");

  const save = async () => {
    const ok = await action.run(async () => {
      await api("/settings", { method: "PATCH", body: { values: draft } });
      return true;
    });
    if (ok) {
      setDraft({});
      settings.reload();
    }
  };

  const input = (s: RuntimeSetting) => {
    const value = s.key in draft ? draft[s.key] : s.value;
    if (typeof s.default === "boolean")
      return <input type="checkbox" checked={Boolean(value)} disabled={!editable} onChange={(e) => setDraft({ ...draft, [s.key]: e.target.checked })} />;
    if (s.choices)
      return <Select value={String(value)} onChange={(v) => setDraft({ ...draft, [s.key]: v })} options={s.choices} />;
    return (
      <input
        type="number"
        className="input w-28"
        value={String(value)}
        min={s.minimum ?? undefined}
        max={s.maximum ?? undefined}
        disabled={!editable}
        onChange={(e) => setDraft({ ...draft, [s.key]: Number(e.target.value) })}
      />
    );
  };

  return (
    <div className="grid gap-3 xl:grid-cols-3">
      <Panel
        title="Runtime settings"
        className="xl:col-span-2"
        bodyClassName=""
        actions={editable && <button className="btn btn-primary btn-sm" disabled={!Object.keys(draft).length || action.busy} onClick={save}>Save changes</button>}
      >
        <ErrorBanner error={action.error ?? settings.error} />
        <DataTable
          rows={settings.data?.runtime}
          loading={settings.loading}
          rowKey={(s) => s.key}
          columns={[
            { header: "Setting", cell: (s) => <><div className="mono text-slate-100">{s.key}</div><div className="text-slate-400">{s.description}</div></> },
            { header: "Value", cell: input },
            { header: "Default", cell: (s) => <span className="text-slate-500">{String(s.default)}</span> },
            { header: "Range", cell: (s) => (s.minimum !== null ? <span className="text-slate-500">{s.minimum}–{s.maximum}</span> : "") },
          ]}
        />
      </Panel>
      <Panel title="Environment (read-only)">
        <p className="mb-2 text-slate-400">Set through <span className="mono">SENTINEL_*</span> environment variables. Secrets are shown only as configured / not configured.</p>
        {settings.data && <KeyValue rows={Object.entries(settings.data.environment).map(([k, v]) => [k, <span key={k} className="mono">{Array.isArray(v) ? v.join(", ") || "none" : String(v)}</span>])} />}
      </Panel>
    </div>
  );
}

function Enrollment() {
  const tokens = useApi<EnrollmentToken[]>("/enrollment-tokens");
  const action = useAction();
  const [description, setDescription] = useState("");
  const [hours, setHours] = useState("24");
  const [created, setCreated] = useState<EnrollmentToken | null>(null);

  const create = async () => {
    const t = await action.run(() => api<EnrollmentToken>("/enrollment-tokens", { method: "POST", body: { description, hours: Number(hours) } }));
    if (t) {
      setCreated(t);
      setDescription("");
      tokens.reload();
    }
  };
  const revoke = async (t: EnrollmentToken) => {
    await action.run(() => api(`/enrollment-tokens/${t.id}`, { method: "DELETE" }));
    tokens.reload();
  };

  return (
    <div className="space-y-3">
      <Panel title="Create enrollment token">
        <p className="mb-2 text-slate-400">
          A token is single-use and expires. The agent exchanges it for its own API key; only a SHA-256 digest of either secret is stored.
        </p>
        <ErrorBanner error={action.error} />
        <div className="flex flex-wrap items-end gap-2">
          <Field label="Description"><input className="input w-64" value={description} onChange={(e) => setDescription(e.target.value)} placeholder="e.g. web-01 rollout" maxLength={200} /></Field>
          <Field label="Valid for"><Select value={hours} onChange={setHours} options={[["1", "1 hour"], ["24", "24 hours"], ["72", "3 days"], ["168", "7 days"]]} /></Field>
          <button className="btn btn-primary" disabled={action.busy} onClick={create}>Create token</button>
        </div>
      </Panel>
      <Panel title="Tokens" bodyClassName="">
        <DataTable
          rows={tokens.data}
          loading={tokens.loading}
          rowKey={(t) => t.id}
          empty="No enrollment tokens."
          columns={[
            { header: "Prefix", cell: (t) => <span className="mono">{t.token_prefix}…</span> },
            { header: "Description", cell: (t) => t.description || "—" },
            { header: "Created", cell: (t) => <Time iso={t.created_at} /> },
            { header: "Expires", cell: (t) => formatDateTime(t.expires_at) },
            { header: "State", cell: (t) => <StatusBadge status={t.revoked ? "revoked" : t.used_at ? "succeeded" : new Date(t.expires_at) < new Date() ? "closed" : "pending"} /> },
            { header: "Endpoint", cell: (t) => (t.endpoint_id ? <span className="mono">{t.endpoint_id.slice(0, 8)}</span> : "—") },
            { header: "", cell: (t) => (!t.revoked && !t.used_at ? <button className="btn btn-sm" onClick={() => revoke(t)}>Revoke</button> : null) },
          ]}
        />
      </Panel>
      {created?.token && (
        <Modal title="Enrollment token created" onClose={() => setCreated(null)} wide footer={<button className="btn" onClick={() => setCreated(null)}>Done</button>}>
          <Notice tone="warn">Copy it now — it is shown only once and cannot be recovered.</Notice>
          <pre className="mono rounded border border-slate-700 bg-slate-950 p-2 break-all whitespace-pre-wrap select-all">{created.token}</pre>
          <div className="label">Enroll an agent</div>
          <pre className="mono rounded border border-slate-800 bg-slate-950 p-2 whitespace-pre-wrap">
            {`sentinel-agent enroll --config agent.toml --token ${created.token}\nsentinel-agent run --config agent.toml`}
          </pre>
        </Modal>
      )}
    </div>
  );
}

function Users() {
  const { user: me } = useAuth();
  const users = useApi<User[]>("/users");
  const action = useAction();
  const [createOpen, setCreateOpen] = useState(false);
  const update = async (u: User, body: Record<string, unknown>) => {
    await action.run(() => api(`/users/${u.id}`, { method: "PATCH", body }));
    users.reload();
  };
  return (
    <Panel title="Users" bodyClassName="" actions={<button className="btn btn-primary btn-sm" onClick={() => setCreateOpen(true)}>Add user</button>}>
      <ErrorBanner error={action.error} />
      <DataTable
        rows={users.data}
        loading={users.loading}
        rowKey={(u) => u.id}
        columns={[
          { header: "Username", cell: (u) => <span className="font-medium text-slate-100">{u.username}</span> },
          { header: "Name", cell: (u) => u.full_name || "—" },
          {
            header: "Role",
            cell: (u) => (
              <Select label="Role" value={u.role} onChange={(v) => update(u, { role: v })} options={["viewer", "analyst", "admin"]} className="h-6" />
            ),
          },
          { header: "Status", cell: (u) => (u.is_active ? "active" : <span className="text-slate-500">disabled</span>) },
          { header: "Last login", cell: (u) => <Time iso={u.last_login_at} /> },
          {
            header: "",
            cell: (u) =>
              u.id !== me?.id && (
                <button className="btn btn-sm" onClick={() => update(u, { is_active: !u.is_active })}>{u.is_active ? "Disable" : "Enable"}</button>
              ),
          },
        ]}
      />
      {createOpen && <CreateUser onClose={() => setCreateOpen(false)} onDone={users.reload} />}
    </Panel>
  );
}

function CreateUser({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [username, setUsername] = useState("");
  const [fullName, setFullName] = useState("");
  const [role, setRole] = useState<Role>("analyst");
  const [password, setPassword] = useState("");
  const action = useAction();
  const submit = async () => {
    const ok = await action.run(async () => {
      await api("/users", { method: "POST", body: { username, full_name: fullName, role, password } });
      return true;
    });
    if (ok) {
      onDone();
      onClose();
    }
  };
  return (
    <Modal
      title="Add user"
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" disabled={action.busy || !username || password.length < 12} onClick={submit}>Create</button>
        </>
      }
    >
      <ErrorBanner error={action.error} />
      <Field label="Username"><input className="input w-full" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="off" /></Field>
      <Field label="Full name"><input className="input w-full" value={fullName} onChange={(e) => setFullName(e.target.value)} /></Field>
      <Field label="Role"><Select value={role} onChange={(v) => setRole(v as Role)} options={["viewer", "analyst", "admin"]} className="w-full" /></Field>
      <Field label="Initial password" hint="12+ characters with three of: lowercase, uppercase, digit, symbol. Share it out of band.">
        <input type="password" className="input w-full" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" />
      </Field>
    </Modal>
  );
}

function DemoLab() {
  const action = useAction();
  const [result, setResult] = useState<Record<string, unknown> | null>(null);
  const seed = async () => {
    const r = await action.run(() => api<Record<string, unknown>>("/demo/seed", { method: "POST" }));
    if (r) setResult(r);
  };
  const reset = async () => {
    if (!window.confirm("Delete all demo endpoints, alerts, incidents and reports? Real telemetry is not touched.")) return;
    const r = await action.run(() => api<Record<string, unknown>>("/demo", { method: "DELETE" }));
    if (r) setResult(r);
  };
  return (
    <Panel title="Demo lab">
      <p className="mb-2 max-w-3xl text-slate-300">
        Loads four simulated endpoints and replays deterministic attack scenarios through the real ingest, detection and automation pipeline:
        SSH brute force into account takeover, encoded PowerShell leading to a C2 listener, resource exhaustion and an endpoint going offline.
      </p>
      <p className="mb-3 max-w-3xl text-slate-400">
        Every demo record is flagged and labelled <span className="text-fuchsia-300">SIMULATED</span>; hosts are named <span className="mono">demo-*</span> and
        addresses come from RFC 5737 documentation ranges. Use the data filter in the top bar to hide it. Re-seeding replaces existing demo data.
      </p>
      <ErrorBanner error={action.error} />
      <div className="flex gap-2">
        <button className="btn btn-primary" disabled={action.busy} onClick={seed}>Load / reload demo data</button>
        <button className="btn btn-danger" disabled={action.busy} onClick={reset}>Remove demo data</button>
      </div>
      {result && <pre className="mono mt-3 rounded border border-slate-800 bg-slate-950 p-2">{JSON.stringify(result, null, 2)}</pre>}
    </Panel>
  );
}
