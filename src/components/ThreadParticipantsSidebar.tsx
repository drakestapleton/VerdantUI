/**
 * Shared Thread & Discussion Participant & Availability Sidebar
 * (`src/components/ThreadParticipantsSidebar.tsx`)
 *
 * Pure presentational component driven by `ThreadParticipantsProjection`.
 * Strictly plain-language (`VUI-UX-JARGON-01`) and read-only with respect to
 * Contacts (never calls `addContact` or promotes external helpers into Contacts).
 */

import type { FC } from 'react';
import { Bot, User, X } from 'lucide-react';
import type {
  ParticipantAvailabilityStatus,
  ProjectedThreadParticipant,
  ThreadParticipantsProjection,
} from '../engine/verdantParticipantAvailability';

export const AVAILABILITY_DOT_CLASS: Readonly<Record<ParticipantAvailabilityStatus, string>> = {
  available: 'bg-emerald-500',
  recent: 'bg-teal-500',
  busy: 'bg-rose-500',
  away: 'bg-amber-500',
  offline: 'bg-slate-400 dark:bg-slate-500',
  'waiting-key': 'bg-amber-400 ring-1 ring-amber-600/60 dark:ring-amber-300/60',
  revoked: 'bg-rose-700 dark:bg-rose-500',
};

export const AVAILABILITY_TEXT_CLASS: Readonly<Record<ParticipantAvailabilityStatus, string>> = {
  available: 'text-emerald-700 dark:text-emerald-300',
  recent: 'text-teal-700 dark:text-teal-300',
  busy: 'text-rose-700 dark:text-rose-300',
  away: 'text-amber-700 dark:text-amber-300',
  offline: 'text-slate-500 dark:text-slate-400',
  'waiting-key': 'text-amber-700 dark:text-amber-300',
  revoked: 'text-rose-700 dark:text-rose-300',
};

export interface ThreadParticipantsSidebarProps {
  readonly projection: ThreadParticipantsProjection;
  readonly variant?: 'panel' | 'inline';
  readonly onClose?: () => void;
  readonly canRemove?: (participant: ProjectedThreadParticipant) => boolean;
  readonly onRemoveParticipant?: (prismId: string) => void;
}

const ParticipantRow: FC<{
  readonly participant: ProjectedThreadParticipant;
  readonly removable: boolean;
  readonly onRemove?: () => void;
}> = ({ participant, removable, onRemove }) => {
  const { availability } = participant;
  const dotClass = AVAILABILITY_DOT_CLASS[availability.status];
  const textClass = AVAILABILITY_TEXT_CLASS[availability.status];
  const helperRelationLabel =
    participant.kind === 'agent'
      ? participant.isOwnHelper
        ? 'Your helper'
        : participant.ownerLabel
          ? `${participant.ownerLabel}'s helper`
          : 'External helper'
      : null;

  return (
    <li
      data-testid={`participant-row-${participant.prismId}`}
      data-availability={availability.status}
      className="group flex items-start justify-between gap-2 rounded-lg px-2 py-1.5 hover:bg-slate-100/80 dark:hover:bg-slate-800/60"
    >
      <div className="flex min-w-0 items-start gap-2">
        <div className="relative mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300">
          {participant.kind === 'agent' ? (
            <Bot className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-300" />
          ) : (
            <User className="h-3.5 w-3.5" />
          )}
          <span
            aria-hidden="true"
            className={`absolute -right-0.5 -bottom-0.5 h-2.5 w-2.5 rounded-full border-2 border-white dark:border-[#0F141C] ${dotClass}`}
          />
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5">
            <span className="truncate text-xs font-medium text-slate-900 dark:text-slate-100">
              {participant.displayName}
            </span>
            {helperRelationLabel && (
              <span className="shrink-0 rounded-full bg-slate-100 px-1.5 py-0.2 text-[10px] font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                {helperRelationLabel}
              </span>
            )}
          </div>
          <div className="mt-0.5 flex flex-wrap items-center gap-x-1.5 text-[11px] leading-tight">
            <span className={`inline-flex items-center gap-1 font-medium ${textClass}`}>
              <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${dotClass}`} />
              <span>{availability.label}</span>
            </span>
          </div>
          <p className="mt-0.5 truncate text-[10px] text-slate-500 dark:text-slate-400">
            {availability.detail}
          </p>
        </div>
      </div>

      {removable && onRemove && (
        <button
          type="button"
          onClick={onRemove}
          aria-label={`Remove ${participant.displayName} from thread`}
          title={`Remove ${participant.displayName}`}
          className="mt-0.5 shrink-0 cursor-pointer rounded p-1 text-slate-400 opacity-70 hover:bg-slate-200/80 hover:text-slate-700 hover:opacity-100 dark:hover:bg-slate-700 dark:hover:text-slate-100"
        >
          <X className="h-3 w-3" />
        </button>
      )}
    </li>
  );
};

export const ThreadParticipantsSidebar: FC<ThreadParticipantsSidebarProps> = ({
  projection,
  variant = 'panel',
  onClose,
  canRemove,
  onRemoveParticipant,
}) => {
  const isInline = variant === 'inline';

  const body = (
    <>
      <div
        className={`flex items-start justify-between gap-2 ${
          isInline
            ? 'border-b border-slate-200/80 pb-2 dark:border-slate-700/80'
            : 'shrink-0 border-b border-slate-200 px-3.5 py-3 dark:border-slate-800'
        }`}
      >
        <div className="min-w-0">
          <h2 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
            Participants ({projection.totalCount})
          </h2>
          <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
            {projection.onlineCount} online
            {projection.waitingKeyCount > 0 ? ` · ${projection.waitingKeyCount} waiting for key` : ''}
          </p>
        </div>
        {onClose && (
          <button
            type="button"
            data-testid="close-participants-sidebar-btn"
            onClick={onClose}
            aria-label="Close participants panel"
            title="Close participants panel"
            className="inline-flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-md text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        )}
      </div>

      <div className={isInline ? 'mt-2.5 space-y-3' : 'min-h-0 flex-1 space-y-4 overflow-y-auto px-2.5 py-3'}>
        {projection.totalCount === 0 ? (
          <p className="px-2 text-xs text-slate-500 dark:text-slate-400">No participants yet.</p>
        ) : (
          <>
            {projection.people.length > 0 && (
              <section aria-label="People">
                <h3 className="mb-1 px-2 text-[10px] font-semibold tracking-wide text-slate-500 uppercase dark:text-slate-400">
                  People ({projection.people.length})
                </h3>
                <ul className="space-y-1">
                  {projection.people.map((person) => (
                    <ParticipantRow
                      key={person.prismId}
                      participant={person}
                      removable={Boolean(onRemoveParticipant && canRemove?.(person))}
                      onRemove={
                        onRemoveParticipant
                          ? () => onRemoveParticipant(person.prismId)
                          : undefined
                      }
                    />
                  ))}
                </ul>
              </section>
            )}

            {projection.helpers.length > 0 && (
              <section aria-label="Helpers">
                <h3 className="mb-1 px-2 text-[10px] font-semibold tracking-wide text-slate-500 uppercase dark:text-slate-400">
                  Helpers ({projection.helpers.length})
                </h3>
                <ul className="space-y-1">
                  {projection.helpers.map((helper) => (
                    <ParticipantRow
                      key={helper.prismId}
                      participant={helper}
                      removable={Boolean(onRemoveParticipant && canRemove?.(helper))}
                      onRemove={
                        onRemoveParticipant
                          ? () => onRemoveParticipant(helper.prismId)
                          : undefined
                      }
                    />
                  ))}
                </ul>
              </section>
            )}
          </>
        )}
      </div>
    </>
  );

  if (isInline) {
    return (
      <aside
        aria-label="Thread participants and availability"
        data-testid="thread-participants-sidebar"
        className="rounded-lg border border-slate-200 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-[#141B26]"
      >
        {body}
      </aside>
    );
  }

  return (
    <>
      {onClose && (
        <div
          className="absolute inset-0 z-20 bg-slate-950/35 xl:hidden"
          onClick={onClose}
          aria-hidden="true"
        />
      )}
      <aside
        aria-label="Thread participants and availability"
        data-testid="thread-participants-sidebar"
        className="absolute inset-y-0 right-0 z-30 flex w-64 max-w-[85vw] flex-col border-l border-slate-200 bg-white shadow-xl dark:border-slate-800 dark:bg-[#0F141C] xl:static xl:z-auto xl:w-64 xl:shrink-0 xl:shadow-none"
      >
        {body}
      </aside>
    </>
  );
};
