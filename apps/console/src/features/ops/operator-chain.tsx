import type { OpsAuditEntry, OpsAuditVerifyResponse } from "@antireverse/protocol";
import { Icon } from "@/components/icons.tsx";
import { formatDateTime } from "@/lib/format.ts";
import { t } from "@/lib/t.ts";

/**
 * The operator chain on `/ops` (slice 18i, step F): whether it verifies, and its newest entries — when, what, and the
 * operator's reason. Every operator switch writes one entry there, both ways (D-205).
 */
export function OperatorChain({
  entries,
  verify,
}: {
  entries: readonly OpsAuditEntry[];
  verify: OpsAuditVerifyResponse;
}) {
  const valid = verify.verify.valid;
  return (
    <div className="flex flex-col gap-3">
      <p
        data-testid="ops-chain-verify"
        data-valid={valid}
        className={`inline-flex items-center gap-1 body-4 ${valid ? "text-fg" : "text-sev-critical-text"}`}
      >
        <Icon name={valid ? "check" : "prohibit"} />
        {valid
          ? t("ops.chain.valid", { entries: verify.verify.entries, seq: verify.head.seq })
          : t("ops.chain.broken", { seq: verify.verify.first_broken_seq ?? 0 })}
      </p>
      {entries.length === 0 ? (
        <p data-testid="ops-chain-empty" className="body-4 text-fg-muted">
          {t("ops.chain.empty")}
        </p>
      ) : (
        <ol className="flex list-none flex-col gap-1">
          {entries.map((entry) => (
            // The summary and the reason are the API's and the operator's text: shown as text only.
            <li
              key={entry.id}
              data-testid="ops-chain-entry"
              data-action={entry.action}
              className="break-words body-5 text-fg"
            >
              <span className="code-3 text-fg-muted">#{entry.seq} </span>
              {t("ops.chain.row", {
                time: formatDateTime(entry.at).text,
                summary: entry.summary,
                reason: entry.reason,
              })}
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}
