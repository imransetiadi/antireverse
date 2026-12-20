-- Slice 26f3: a target and a Campaign can be tagged to one App.
--
-- A target without an App is the Organization's, as before; one with an App is managed by a Member with an admin grant
-- on it. A Campaign takes the tag of its target when it is created. The tag is not an authorisation: the Rules of
-- Engagement stay the Organization's own, signed by its Owner or Admin. When an App is deleted its targets and
-- Campaigns stay, as the Organization's (a Campaign is evidence of a test that ran; it is not deleted with an App).

ALTER TABLE targets ADD COLUMN app_id text REFERENCES apps(id) ON DELETE SET NULL;
ALTER TABLE campaigns ADD COLUMN app_id text REFERENCES apps(id) ON DELETE SET NULL;
