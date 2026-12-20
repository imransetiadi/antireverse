# Slice 26e: Member writes

D-260. The gate admits three exact write routes for a Member with an admin grant; `appAccess` in each handler decides
by the row's App (ok, forbidden for a viewer grant, hidden for no grant). Tests first (two failed before the code);
mutation check: removing the handler check fails two tests.
