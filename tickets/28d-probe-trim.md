# Ticket 28d: Bound what the probe Organization stores

The probes (slice 18g) publish a Policy version and write an audit entry every minute: about 3 MB a day. Events already age out. D-265: the API trims the probe Organization (newest 50 Policy versions, last day of audit entries) at provisioning and every 6 hours. Status: built (see MEMORY.md §12).
