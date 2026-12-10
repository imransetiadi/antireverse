import type { MembersResponse } from "@antireverse/protocol";
import { formatDateTime } from "@/lib/format.ts";
import { t } from "@/lib/t.ts";

const HEAD = "h-10 px-3 text-start caption-1 text-fg-muted whitespace-nowrap";
const CELL = "h-10 px-3 py-2 align-middle";

/** The members of the Organization (slice 24a), oldest first, read only. Owner is the only role until slice 24c. */
export function MemberList({ organization, members }: { organization: string; members: MembersResponse["members"] }) {
  if (members.length === 0) {
    return (
      <p data-testid="members-empty" className="text-fg-muted">
        {t("members.empty")}
      </p>
    );
  }
  const caption = t("members.caption", { organization });
  return (
    <section
      aria-label={caption}
      // biome-ignore lint/a11y/noNoninteractiveTabindex: a scrollable region must be reachable by keyboard
      tabIndex={0}
      className="overflow-x-auto"
    >
      <table className="w-full border-collapse text-start body-5">
        <caption className="sr-only">{caption}</caption>
        <thead>
          <tr className="border-border border-b">
            <th scope="col" className={HEAD}>
              {t("members.col.email")}
            </th>
            <th scope="col" className={HEAD}>
              {t("members.col.role")}
            </th>
            <th scope="col" className={HEAD}>
              {t("members.col.joined")}
            </th>
          </tr>
        </thead>
        <tbody>
          {members.map((member) => {
            const joined = formatDateTime(member.created_at);
            return (
              <tr key={member.user_id} data-testid="member-row" className="border-border border-b">
                <th scope="row" className={`${CELL} break-all text-start title-5 text-fg`}>
                  {member.email}
                </th>
                <td className={CELL}>{t("onboarding.role.owner")}</td>
                <td className={`${CELL} code-3 whitespace-nowrap`}>
                  <time dateTime={joined.iso}>{joined.text}</time>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </section>
  );
}
