-- Keep one claim per opted-in attempt, retained with its launch evidence.
-- STRICT ANY retains input storage classes so textual or real timestamps cannot be coerced.
CREATE TABLE trusted_launch_claims (
  attempt_id TEXT NOT NULL PRIMARY KEY REFERENCES attempts(id) ON DELETE RESTRICT,
  payload_sha256 ANY NOT NULL CHECK (
    typeof(payload_sha256) = 'text' AND length(payload_sha256) = 64
    AND length(CAST(payload_sha256 AS BLOB)) = 64 AND payload_sha256 NOT GLOB '*[^0-9a-f]*'
  ),
  route_binding ANY CHECK (route_binding IS NULL OR (
    typeof(route_binding) = 'text' AND length(CAST(route_binding AS BLOB)) BETWEEN 1 AND 1024
    AND json_valid(route_binding) = 1
  )),
  requested_at_us ANY NOT NULL CHECK (typeof(requested_at_us) = 'integer' AND requested_at_us >= 0),
  expires_at_us ANY NOT NULL CHECK (
    typeof(expires_at_us) = 'integer' AND expires_at_us > requested_at_us
    AND expires_at_us - requested_at_us <= 5000000
  ),
  consumed_at_us ANY CHECK (
    consumed_at_us IS NULL OR (typeof(consumed_at_us) = 'integer'
      AND consumed_at_us >= requested_at_us AND consumed_at_us < expires_at_us)
  )
) STRICT;
