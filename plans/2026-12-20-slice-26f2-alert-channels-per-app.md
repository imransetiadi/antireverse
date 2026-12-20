# Slice 26f2: alert channels per App

D-261. Migration 0063 adds `alert_channels.app_id`. Dispatch asks for the channels of the incident's App (untagged plus
tagged). Member routes: list (filtered), create (tagged, App administered), test, resend, delete (channel of an
administered App). Tests first (both failed before the code): `alert-channels-app-scope.test.ts`.
