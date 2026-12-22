import { useState } from "react";
import { IconTrash } from "@tabler/icons-react";
import { AIChatSummary, api, fmtTime } from "../api";
import { AIAuditView } from "../components/aiaudit";
import { ChatView, openChat, useAIChat } from "../components/aichat";
import { Badge, ConfirmButton, PageHead, useLoad } from "../components/ui";
import { tr } from "../i18n";

export default function Ai() {
  const [tab, setTab] = useState<"chat" | "audit">(() => (window.location.hash === "#protokoll" ? "audit" : "chat"));
  const { chat, busy } = useAIChat();
  const list = useLoad(() => api.get<{ chats: AIChatSummary[] }>("/api/ai/chats"), [chat?.id, chat?.updated]);

  async function remove(id: string) {
    await api.del(`/api/ai/chats/${id}`);
    if (chat?.id === id) openChat(null);
    list.reload();
  }

  return (
    <>
      <PageHead title={tr("ui.aiChat")} sub={tr("aiPage.askQuestionsAndGetChanges")} />
      <div className="tabs">
        <button className={`tab ${tab === "chat" ? "active" : ""}`} onClick={() => setTab("chat")}>
          Chat
        </button>
        <button className={`tab ${tab === "audit" ? "active" : ""}`} onClick={() => setTab("audit")}>
          {tr("aiPage.log")}
        </button>
      </div>
      {tab === "chat" && (
        <div className="ai-page">
          <div className="card ai-list">
            <button className="btn sm" style={{ width: "100%", justifyContent: "center" }} disabled={busy} onClick={() => openChat(null)}>
              {tr("ui.newChat")}
            </button>
            <ul className="list-plain">
              {(list.data?.chats ?? []).map((c) => (
                <li key={c.id} className={`ai-list-item ${chat?.id === c.id ? "active" : ""}`}>
                  <button className="link-btn" disabled={busy} onClick={() => openChat(c.id)}>
                    {c.title || tr("ui.newChat")}
                  </button>
                  <span className="small muted">
                    {fmtTime(c.updated)} {c.pending > 0 && <Badge kind="warn">{tr("aiPage.open", { pending: c.pending })}</Badge>}
                  </span>
                  <ConfirmButton className="icon-btn" confirmText={tr("ui.delete")} onConfirm={() => remove(c.id)}>
                    <IconTrash size={14} />
                  </ConfirmButton>
                </li>
              ))}
            </ul>
            <p className="small muted" style={{ marginBottom: 0 }}>
              {tr("aiPage.chatsCanBeDeletedThe")}
            </p>
          </div>
          <div className="card" style={{ padding: 0 }}>
            <ChatView />
          </div>
        </div>
      )}
      {tab === "audit" && <AIAuditView />}
    </>
  );
}
