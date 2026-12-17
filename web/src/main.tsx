import { useEffect, useState, type FormEvent, type ReactNode } from "react"
import { createRoot } from "react-dom/client"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import "./style.css"

type Source = { id: string; name: string; configured: boolean; accepts: string[] }
type Evidence = { source: string; name: string; ok: boolean; error?: string; apiError?: string; url?: string;
  report?: { fields: Record<string, string | number>; summary: string; alert: { label: string; tone: string; task?: string } };
  web?: { status: string; lines: string[]; message: string; observedAt: string; truncated: boolean } }
type Highlights = [string[][], string[][], [string, string, boolean][], string[]]
type Lookup = { value: string; results: Evidence[]; highlights?: Highlights }
type Cve = { id: string; title?: string; published?: string; url: string; enrichment?: {
  selected_cvss?: { score: number }; epss?: { probability: number }; kev?: { listed: boolean };
  sources?: Record<string, { status: string; stale?: boolean; updated_at?: string }> } }
type CveResults = { results: Cve[]; index?: { status: string; offset: number }; filtered_total?: number;
  candidates_evaluated?: number; total?: number }
type Search = { id?: string; search?: string; since?: string; limit: number; sort: string; enrich: boolean; kev?: true; offset?: number }

function useQuery<T>() {
  const [data, setData] = useState<T>()
  const [pending, setPending] = useState(false)
  const [error, setError] = useState("")
  async function run(path: string, body?: object) {
    setPending(true); setError(""); setData(undefined)
    try {
      const response = await fetch(path, body ? {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
      } : undefined)
      const payload = await response.json()
      if (!response.ok && !(response.status === 502 && Array.isArray(payload.results))) {
        throw new Error(payload.message || payload.error || `HTTP ${response.status}`)
      }
      setData(payload)
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Falha na consulta.")
    } finally {
      setPending(false)
    }
  }
  return { data, pending, error, run }
}

function Status({ pending, error }: { pending: boolean; error: string }) {
  return <div role="status" className={error ? "error" : "muted"}>{error || (pending && "Consultando…")}</div>
}

function Panel({ title, children }: { title: string; children: ReactNode }) {
  return <Card><CardHeader><CardTitle>{title}</CardTitle></CardHeader><CardContent>{children}</CardContent></Card>
}

function Rows({ values }: { values: [string, string | number][] }) {
  return <dl>{values.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
}

function Summary({ highlights }: { highlights: Highlights }) {
  const [locations, signals, pairs, positive] = highlights
  const matches = pairs.filter(pair => pair[2]).length
  return <div className="grid-two">
    <Panel title="Geolocalização estimada e reputação">
      <Rows values={[...locations, ...signals].map(([label, value]) => [label, value])} />
      {!locations.length && <p className="muted">Sem estimativa nas fontes consultadas.</p>}
    </Panel>
    <Panel title="Comparativo entre fontes">
      <p>{pairs.length ? `${Math.round(100 * matches / pairs.length)}% de concordância de país (${matches}/${pairs.length} pares)`
        : "Sem pares comparáveis para concordância de país."}</p>
      <Rows values={pairs.map(([a, b, match]) => [`${a} × ${b}`, match ? "Concordam" : "Divergem"])} />
      {!!positive.length && <p>{positive.length} fonte(s) com sinais de reputação · {positive.join(", ")}</p>}
    </Panel>
  </div>
}

const priority = ["virustotal", "abuseipdb", "mxtoolbox", "ipinfo", "ripestat"]
function order(source: string) {
  const index = priority.indexOf(source)
  return index < 0 ? priority.length : index
}

function EvidenceCard({ item }: { item: Evidence }) {
  const { report, web } = item
  const fields = Object.entries(report?.fields ?? {})
  const origin = !item.ok ? "Falha" : web?.status === "captured" ? (fields.length ? "Web + API" : "Web") : "API"
  const keys: Record<string, string[]> = {
    virustotal: ["Malicioso", "Suspeito", "Sem veredito", "Última análise"],
    abuseipdb: ["Confiança de abuso", "Denúncias em 90 dias", "Última denúncia", "Tipo de uso", "Provedor"],
    ipinfo: ["Country", "City", "ASN", "Company", "Range", "AS Type"],
    ripestat: ["Prefix is part of", "announced by:", "Abuse Contact"],
    rdap: ["Network Name:", "Network Type:", "Address Range:", "CIDR Prefix(es):"],
    shodan: ["Country", "Organization", "ISP", "ASN"],
  }
  const lines = web?.lines ?? []
  const selected = keys[item.source] ?? []
  const webFields: [string, string][] = selected.flatMap(key => {
    const index = lines.indexOf(key)
    return index >= 0 && lines[index + 1] ? [[key.replace(/:$/, ""), lines[index + 1]]] : []
  })
  const orderedFields = selected.length ? selected.flatMap(key => fields.filter(([name]) => name === key)) : fields.slice(0, 3)
  return <Panel title={item.name}>
    <Badge variant={item.ok ? "secondary" : "destructive"}>{origin}</Badge>
    <Rows values={orderedFields.length ? orderedFields : webFields} />
    <p className={report?.alert.tone === "red" || !item.ok ? "error" : report?.alert.tone === "orange" ? "warning" : "muted"}>
      {report?.alert.label || item.error}
    </p>
    {!fields.length && !webFields.length && !!lines.length && <pre>{lines.slice(0, 6).join("\n")}</pre>}
    {(report || web) && <details><summary>Detalhes</summary>
      {report && <><p>{report.summary}</p>{report.alert.task && <p>{report.alert.task}</p>}
        {!!fields.length && <><h3>Dados da API</h3><Rows values={fields} /></>}</>}
      {item.apiError && <p>API · {item.apiError}</p>}
      {web && <><h3>Coleta web</h3><p>{web.message} {web.observedAt}</p>
        {web.truncated && <p>Captura limitada.</p>}<pre>{lines.join("\n")}</pre></>}
    </details>}
    {item.url && <a href={item.url} target="_blank" rel="noreferrer">Abrir fonte ↗</a>}
  </Panel>
}

function Reputation() {
  const query = useQuery<Lookup>()
  const rows = query.data?.results ?? []
  const successes = rows.filter(row => row.ok).length
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    void query.run("/v1/lookup", { value: String(new FormData(event.currentTarget).get("indicator")).trim() })
  }
  return <>
    <h1>Reputação</h1>
    <form className="search" onSubmit={submit}>
      <Input aria-label="Indicador" name="indicator" placeholder="IP, domínio ou hash" required maxLength={253} />
      <Button disabled={query.pending}>Consultar</Button>
    </form>
    <Status {...query} />
    {query.data && <>
      <div className="stats"><span><b>{rows.length}</b> consultadas</span><span><b>{successes}</b> com resposta</span>
        <span><b>{rows.length - successes}</b> com falha</span></div>
      {query.data.highlights && <Summary highlights={query.data.highlights} />}
      <div className="grid-two">{[...rows].sort((a, b) => Number(b.ok) - Number(a.ok) || order(a.source) - order(b.source))
        .map(item => <EvidenceCard key={item.source} item={item} />)}</div>
    </>}
  </>
}

function Cves() {
  const query = useQuery<CveResults>()
  const [search, setSearch] = useState<Search>()
  function run(options: Search) {
    setSearch(options)
    void query.run("/v1/cves/search", options)
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const term = String(form.get("term")).trim()
    const since = String(form.get("since")).trim()
    run({
      ...(/^CVE-\d{4}-\d{4,}$/i.test(term) ? { id: term.toUpperCase() } : {
        ...(term && { search: term }), ...(since && { since }),
      }),
      limit: Number(form.get("limit")), sort: String(form.get("sort")), enrich: form.has("enrich"),
      ...(form.has("kev") && { kev: true }),
    })
  }
  const { data } = query
  const offset = data?.index?.offset ?? 0
  return <>
    <h1>CVEs</h1>
    <form onSubmit={submit}>
      <div className="search"><Input aria-label="CVE ou termo" name="term" placeholder="ID CVE ou termo de pesquisa" />
        <Button disabled={query.pending}>Pesquisar</Button></div>
      <div className="filters"><label>Janela <Input name="since" defaultValue="7d" /></label>
        <label>Limite <Input type="number" name="limit" min={1} max={1000} defaultValue={20} required /></label>
        <label>Ordenação <select name="sort">{Object.entries({ date: "Publicação", cvss: "CVSS", epss: "EPSS",
          kev: "KEV", severity: "Severidade" }).map(([key, value]) => <option key={key} value={key}>{value}</option>)}</select></label>
        <label><input name="enrich" type="checkbox" /> Enriquecer</label>
        <label><input name="kev" type="checkbox" /> Somente KEV</label>
      </div>
    </form>
    <Status {...query} />
    {data && <Panel title={data.index ? `Índice ${data.index.status} · ${data.filtered_total} após filtros` : `${data.results.length} resultados`}>
      {data.candidates_evaluated !== undefined && <p>{data.candidates_evaluated} de {data.total} candidatos avaliados.</p>}
      <div className="table"><table><thead><tr>{["CVE", "Publicação", "CVSS", "EPSS", "KEV", "Título"].map(label =>
        <th key={label}>{label}</th>)}</tr></thead><tbody>{data.results.map(item => {
          const evidence = item.enrichment
          return <tr key={item.id}><td><details><summary>{item.id}</summary>
            <a href={item.url} target="_blank" rel="noreferrer">Abrir registro ↗</a>
            <Rows values={Object.entries(evidence?.sources ?? {}).map(([name, value]) => [
              name, `${value.status}${value.stale ? " · desatualizada" : ""} · ${value.updated_at ?? "data indisponível"}`,
            ])} /></details></td>
            <td>{item.published?.slice(0, 10) || "—"}</td><td>{evidence?.selected_cvss?.score ?? "—"}</td>
            <td>{evidence?.epss ? `${(evidence.epss.probability * 100).toFixed(2)}%` : "—"}</td>
            <td>{evidence?.kev ? evidence.kev.listed ? "Sim" : "Não listado" : "—"}</td><td>{item.title || "—"}</td></tr>
        })}</tbody></table></div>
      {search && data.index && <div className="filters">
        <Button variant="outline" disabled={offset === 0} onClick={() => run({ ...search, offset: Math.max(0, offset - search.limit) })}>Anterior</Button>
        <Button variant="outline" disabled={offset + search.limit >= (data.filtered_total ?? 0)}
          onClick={() => run({ ...search, offset: offset + search.limit })}>Próxima</Button>
      </div>}
    </Panel>}
  </>
}

function Sources() {
  const query = useQuery<Source[]>()
  return <>
    <div className="search"><h1>Fontes</h1><Button disabled={query.pending} onClick={() => query.run("/v1/sources")}>Atualizar</Button></div>
    <Status {...query} />
    {query.data && <Panel title={`${query.data.length} fontes`}><div className="table"><table><thead><tr>
      <th>ID</th><th>Fonte</th><th>Estado</th><th>Tipos</th></tr></thead><tbody>{query.data.map(source =>
      <tr key={source.id}><td>{source.id}</td><td>{source.name}</td><td>{source.configured ? "Ativa" : "Sem chave"}</td>
        <td>{source.accepts.join(", ")}</td></tr>)}</tbody></table></div></Panel>}
  </>
}

function App() {
  const [tab, setTab] = useState("reputation")
  useEffect(() => {
    const keys: Record<string, string> = { F1: "reputation", F2: "cves", F3: "sources" }
    function shortcut(event: KeyboardEvent) {
      if (keys[event.key]) {
        event.preventDefault()
        setTab(keys[event.key])
      }
    }
    window.addEventListener("keydown", shortcut)
    return () => window.removeEventListener("keydown", shortcut)
  }, [])
  return <main>
    <header><strong>Alt</strong><Badge variant="outline">Local</Badge></header>
    <Tabs value={tab} onValueChange={setTab}>
      <TabsList><TabsTrigger value="reputation">Reputação</TabsTrigger><TabsTrigger value="cves">CVEs</TabsTrigger>
        <TabsTrigger value="sources">Fontes</TabsTrigger></TabsList>
      <TabsContent value="reputation" forceMount hidden={tab !== "reputation"}><Reputation /></TabsContent>
      <TabsContent value="cves" forceMount hidden={tab !== "cves"}><Cves /></TabsContent>
      <TabsContent value="sources" forceMount hidden={tab !== "sources"}><Sources /></TabsContent>
    </Tabs>
  </main>
}

createRoot(document.getElementById("root")!).render(<App />)
