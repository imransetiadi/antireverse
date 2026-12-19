import type { SessionsResponse } from "@antireverse/protocol";
import { endOtherSessionsAction, endSessionAction } from "@/app/actions.ts";
import { Button } from "@/components/button.tsx";
import { formatDateTime } from "@/lib/format.ts";
import { t } from "@/lib/t.ts";

const HEAD = "h-10 px-3 text-start caption-1 text-fg-muted whitespace-nowrap";
const CELL = "h-10 px-3 py-2 align-middle";

/** The member's live sessions (slice 24d): times only, never a token. The one in use cannot be ended from here. */
export function SessionList({ sessions }: { sessions: SessionsResponse["sessions"] }) {
  const others = sessions.filter((session) => !session.current).length;
  return (
    <div className="flex flex-col gap-3">
      <p className="text-fg-muted">{t("security.sessions.lead")}</p>
      <section
        // biome-ignore lint/a11y/noNoninteractiveTabindex: a scrollable region must be reachable by keyboard
        tabIndex={0}
        aria-label={t("security.sessions.caption")}
        className="overflow-x-auto"
      >
        <table className="w-full border-collapse text-start body-5">
          <caption className="sr-only">{t("security.sessions.caption")}</caption>
          <thead>
            <tr className="border-border border-b">
              <th scope="col" className={HEAD}>
                {t("security.sessions.col.started")}
              </th>
              <th scope="col" className={HEAD}>
                {t("security.sessions.col.used")}
              </th>
              <th scope="col" className={HEAD}>
                {t("security.sessions.col.expires")}
              </th>
              <th scope="col" className={HEAD}>
                {t("security.col.actions")}
              </th>
            </tr>
          </thead>
          <tbody>
            {sessions.map((session) => {
              const started = formatDateTime(session.created_at);
              const used = formatDateTime(session.last_used_at);
              const expires = formatDateTime(session.expires_at);
              return (
                <tr
                  key={session.id}
                  data-testid="session-row"
                  data-current={session.current}
                  className="border-border border-b"
                >
                  <th scope="row" className={`${CELL} code-3 whitespace-nowrap text-start`}>
                    <time dateTime={started.iso}>{started.text}</time>
                  </th>
                  <td className={`${CELL} code-3 whitespace-nowrap`}>
                    <time dateTime={used.iso}>{used.text}</time>
                  </td>
                  <td className={`${CELL} code-3 whitespace-nowrap`}>
                    <time dateTime={expires.iso}>{expires.text}</time>
                  </td>
                  <td className={CELL}>
                    {session.current ? (
                      <span className="title-5 text-fg">{t("security.sessions.current")}</span>
                    ) : (
                      <form action={endSessionAction}>
                        <input type="hidden" name="session" value={session.id} />
                        <Button
                          type="submit"
                          variant="secondary"
                          aria-label={t("security.sessions.end.label", { started: started.text })}
                        >
                          {t("security.sessions.end")}
                        </Button>
                      </form>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </section>
      {others === 0 ? null : (
        <form action={endOtherSessionsAction}>
          <Button type="submit" variant="secondary" data-testid="sessions-end-others">
            {t("security.sessions.endOthers")}
          </Button>
        </form>
      )}
    </div>
  );
}
