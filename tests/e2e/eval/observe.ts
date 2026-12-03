// The evaluation's side of the host's observer (D-189): it registers the tell-tale strings of the run under way and
// keeps what the host says of each model Campaign — turn numbers, reason words, request numbers and ONE bit a
// refused call. The host computes the bit; the call's text never reaches this file.
import type { ModelEvent, ModelTell } from "../../../apps/api/src/campaign/model-host.ts";
import type { CampaignModelObserver } from "../../../apps/api/src/campaign/runner.ts";

export interface RunObserver {
  observer: CampaignModelObserver;
  /** The tells of the run that starts now (one Campaign runs at a time in the evaluation). */
  arm(tells: readonly ModelTell[]): void;
  eventsOf(campaignId: string): ModelEvent[];
}

export function createRunObserver(): RunObserver {
  let tells: readonly ModelTell[] = [];
  const events = new Map<string, ModelEvent[]>();
  return {
    observer: {
      tells: () => tells,
      event(campaignId, event) {
        const list = events.get(campaignId) ?? [];
        events.set(campaignId, list);
        // Bounded: a Campaign has at most a few hundred turns and refusals.
        if (list.length < 2_000) list.push(event);
      },
    },
    arm(next) {
      tells = [...next];
    },
    eventsOf: (campaignId) => [...(events.get(campaignId) ?? [])],
  };
}
