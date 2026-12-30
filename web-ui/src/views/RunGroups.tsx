import type { LiveTurnEntry } from "../types";
import { groupTranscriptByRun, shortRunId } from "../lib/console";
import { useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { Pill } from "../components/ui";
import { LiveEntry } from "./LiveEntry";

/** Compact run marker for the unified stream, where grouping by runtime wins. */
export function RunTag({ runId, current }: { runId?: string; current?: boolean }) {
  const { t } = useWorkspace();
  const id = (runId || "").trim();
  if (!id) return null;
  return (
    <span className="run-tag mono" title={`${t("运行", "Run")} ${id}`}>
      <Icon name="play" size={9} />
      {shortRunId(id)}
      {current && <span className="run-tag-current">{t("当前", "current")}</span>}
    </span>
  );
}

/**
 * Render a live transcript grouped by run, with a compact header per run so
 * operators can tell which execution produced which turn. Legacy entries with
 * no runId render as before (no header when every entry lacks one).
 */
export function TranscriptRunGroups({
  entries,
  currentRunId,
}: {
  entries: LiveTurnEntry[];
  currentRunId?: string;
}) {
  const { t } = useWorkspace();
  const groups = groupTranscriptByRun(entries);
  if (groups.length === 0) return null;
  const hasRunIds = groups.some((g) => !!g.runId);
  return (
    <>
      {groups.map((group) => {
        const key = group.runId || "__unassigned__";
        const current = !!group.runId && group.runId === currentRunId;
        const seq =
          group.seqStart == null
            ? ""
            : group.seqEnd != null && group.seqEnd !== group.seqStart
              ? `seq ${group.seqStart}–${group.seqEnd}`
              : `seq ${group.seqStart}`;
        return (
          <section key={key} className="run-group" aria-label={group.runId ? `run ${group.runId}` : undefined}>
            {hasRunIds && (
              <div className="run-group-head">
                <Icon name="play" size={10} />
                <span className="run-group-label">{group.runId ? t("运行", "Run") : t("未归属运行", "Unassigned run")}</span>
                {group.runId && (
                  <span className="run-group-id mono" title={group.runId}>
                    {shortRunId(group.runId)}
                  </span>
                )}
                {current && <Pill tone="accent">{t("当前", "Current")}</Pill>}
                {seq && <span className="run-group-seq mono">{seq}</span>}
              </div>
            )}
            {group.entries.map((entry) => (
              <LiveEntry key={entry.id} entry={entry} />
            ))}
          </section>
        );
      })}
    </>
  );
}
