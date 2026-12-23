import { useState } from "react";
import { api, defaultMcpEndpoint, downloadFile, errMsg, McpInfo, TokenCreated } from "../api";
import { navigate } from "../router";
import { CreateTokenForm, NewTokenBox, ScopeBadge } from "../components/tokens";
import { Badge, CopyBlock, ErrorBox, PageHead, Spinner, useLoad, useToast } from "../components/ui";
import { tr, Rich } from "../i18n";

const TOKEN_PLACEHOLDER = "<TOKEN>";

function link(path: string, label: string) {
  return (
    <a
      href={path}
      onClick={(e) => {
        e.preventDefault();
        navigate(path);
      }}
    >
      {label}
    </a>
  );
}

export default function Mcp() {
  const info = useLoad(() => api.get<McpInfo>("/api/mcp/info"));
  const [created, setCreated] = useState<TokenCreated | null>(null);
  const [certBusy, setCertBusy] = useState(false);
  const toast = useToast();

  const endpoint = info.data?.endpoint || defaultMcpEndpoint();
  const token = created?.token ?? TOKEN_PLACEHOLDER;
  const tools = info.data?.tools ?? [];

  const cli = `claude mcp add --transport http caddyevolved ${endpoint} --header "Authorization: Bearer ${token}"`;
  const json = JSON.stringify(
    { mcpServers: { caddyevolved: { type: "http", url: endpoint, headers: { Authorization: `Bearer ${token}` } } } },
    null,
    2,
  );
  const curl = `curl -k -X POST ${endpoint} \\
  -H "Authorization: Bearer ${token}" \\
  -H "Content-Type: application/json" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'`;

  async function downloadCert() {
    setCertBusy(true);
    try {
      await downloadFile("/api/ui.crt", "caddyevolved-ui.crt");
    } catch (e) {
      toast("err", errMsg(e));
    } finally {
      setCertBusy(false);
    }
  }

  return (
    <>
      <PageHead
        title={tr("mcpPage.aiMcp")}
        sub={tr("mcpPage.modelContextProtocolAiAssistants")}
      />

      <div className="grid grid-2" style={{ alignItems: "start" }}>
        <div className="card stack">
          <h2 style={{ margin: 0 }}>Endpoint</h2>
          <CopyBlock text={endpoint} />
          <p className="small muted" style={{ margin: 0 }}>
            <Rich k="mcpPage.streamableHttpPostOnlyAuthentication" tags={[(c) => <span className="mono">{c}</span>]} />
          </p>
          {info.error ? <div className="alert warn small">{tr("mcpPage.serverInformationNotAvailableThe", { error: errMsg(info.error) })}</div> : null}
        </div>

        <div className="card stack">
          <h2 style={{ margin: 0 }}>{tr("mcpPage.security")}</h2>
          <ul className="small" style={{ margin: 0, paddingLeft: 18 }}>
            <li>
              <ScopeBadge scope="read" />{" "}{tr("mcpPage.preferReadTokensTheAi")}
            </li>
            <li>
              <ScopeBadge scope="write" />{" "}{tr("mcpPage.aWriteTokenAllowsThe")}
            </li>
            <li><Rich k="mcpPage.everyCallAppearsInThe" tags={[link("/audit", "Audit Log")]} /></li>
            <li><Rich k="mcpPage.tokensCanBeRevokedAt" tags={[link("/settings", tr("ui.settings"))]} /></li>
          </ul>
        </div>
      </div>

      <div className="card stack" style={{ marginTop: 16 }}>
        <h2 style={{ margin: 0 }}>{tr("ui.setup")}</h2>

        <h3 style={{ margin: 0 }}>{tr("mcpPage.n1CreateAToken")}</h3>
        {created ? (
          <NewTokenBox created={created} />
        ) : (
          <>
            <CreateTokenForm defaultName={tr("mcpPage.aiClient")} compact onCreated={setCreated} />
            <p className="small muted" style={{ margin: 0 }}>
              <Rich k="mcpPage.orManageExistingTokensIn" p={{ TOKEN_PLACEHOLDER }} tags={[(c) => <span className="mono">{c}</span>, link("/settings", tr("ui.settings"))]} />
            </p>
          </>
        )}

        <h3 style={{ margin: 0 }}>{tr("mcpPage.n2ConnectTheClient")}</h3>
        <div className="stack" style={{ gap: 8 }}>
          <div className="small">
            <strong>Claude Code (CLI)</strong>
          </div>
          <CopyBlock text={cli} wrap />
          <div className="small">
            <strong>{tr("mcpPage.jsonConfiguration")}</strong> <span className="muted">{tr("mcpPage.claudeDesktopCursorOtherMcp")}</span>
          </div>
          <CopyBlock text={json} />
          <div className="small">
            <strong>{tr("mcpPage.testWithCurl")}</strong>
          </div>
          <CopyBlock text={curl} />
        </div>

        <h3 style={{ margin: 0 }}>{tr("mcpPage.n3TlsCertificate")}</h3>
        <p className="small" style={{ margin: 0 }}>
          {tr("mcpPage.theWebInterfaceUsesA")}
        </p>
        <div className="row" style={{ gap: 10, flexWrap: "wrap" }}>
          <button className="btn" type="button" onClick={downloadCert} disabled={certBusy}>
            {certBusy && <Spinner />}{" "}{tr("mcpPage.downloadTheUiCertificate")}
          </button>
          {info.data && !info.data.uiCertAvailable && <Badge kind="warn">{tr("mcpPage.noCertificateAvailable")}</Badge>}
        </div>
        <ul className="small" style={{ margin: 0, paddingLeft: 18 }}>
          <li>
            <Rich k="mcpPage.nodeBasedClientsClaudeCode" tags={[(c) => <span className="mono">{c}</span>]} />
          </li>
          <li>
            <Rich k="mcpPage.orPublishCaddyevolvedAsA" tags={[(c) => <span className="mono">{c}</span>, link("/sites", "Sites")]} />
          </li>
        </ul>
      </div>

      <div className="card stack" style={{ marginTop: 16 }}>
        <h2 style={{ margin: 0 }}>{tr("mcpPage.whatTheAiCanDo")}</h2>
        <ErrorBox error={info.error} />
        {info.loading && !info.data && <Spinner />}
        {tools.length > 0 && (
          <div className="table-wrap">
            <table className="compact">
              <thead>
                <tr>
                  <th>{tr("ui.tool")}</th>
                  <th>{tr("mcpPage.description")}</th>
                  <th>{tr("ui.type")}</th>
                </tr>
              </thead>
              <tbody>
                {tools.map((t) => (
                  <tr key={t.name}>
                    <td className="mono small">{t.name}</td>
                    <td className="small">{t.description}</td>
                    <td>{t.readOnly ? <Badge kind="info">{tr("mcpPage.readOnly")}</Badge> : <Badge kind="warn">{tr("mcpPage.changesThings")}</Badge>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
