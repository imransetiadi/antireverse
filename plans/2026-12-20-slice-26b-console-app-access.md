# Slice 26b: per-App access in the Console

Design (Jev 0.6, D-257): an inline details panel in each Member row of Settings → Members, one select per App
(No access, Viewer, Admin), server actions, no client script. Owner only; the API enforces everything.

Steps: client calls (list, set, remove), `setMemberAppAction`, notices, role select offers Member, page loads Apps and
grants for an Owner, component and client tests, typecheck. Not in this slice: the shell and App list as a scoped
Member sees them, App-keyed resources (26c), invitations with grants (26d).
