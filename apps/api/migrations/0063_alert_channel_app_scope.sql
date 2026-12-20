-- Slice 26f2: an alert channel can be tagged to one App.
--
-- A channel without an App is the Organization's, as before: it hears of every App's Incidents and reminders. A channel
-- with an App hears of that App's alone, and a Member with an admin grant on the App manages it. A channel ends with
-- its App.

ALTER TABLE alert_channels ADD COLUMN app_id text REFERENCES apps(id) ON DELETE CASCADE;
