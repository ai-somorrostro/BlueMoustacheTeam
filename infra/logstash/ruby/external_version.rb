require "time"

def register(params)
  @source_field = params.fetch("source_field")
end

def filter(event)
  value = event.get(@source_field)
  if value.nil?
    event.tag("_invalid_external_version")
    return [event]
  end
  unless value.is_a?(String)
    event.tag("_invalid_external_version")
    return [event]
  end

  begin
    timestamp = value.match?(/(?:[zZ]|[+-]\d{2}:?\d{2})\z/) ? value : "#{value}Z"
    event.set("[@metadata][external_version]", (Time.iso8601(timestamp).to_r * 1000).to_i)
  rescue ArgumentError, TypeError
    event.tag("_invalid_external_version")
  end
  [event]
end

test "offsetless source timestamps are interpreted as UTC milliseconds" do
  parameters { { "source_field" => "modificado" } }
  in_event { { "modificado" => "2026-01-01T00:00:00.000" } }
  expect("sets the epoch millisecond version") do |events|
    events.length == 1 && events.first.get("[@metadata][external_version]") == 1767225600000
  end
end

test "explicit timezone offsets preserve the same instant" do
  parameters { { "source_field" => "scraped_at" } }
  in_event { { "scraped_at" => "2026-01-01T01:00:00+01:00" } }
  expect("normalizes offset timestamps to epoch milliseconds") do |events|
    events.length == 1 && events.first.get("[@metadata][external_version]") == 1767225600000
  end
end

test "invalid dates are tagged for the dead-letter route" do
  parameters { { "source_field" => "modificado" } }
  in_event { { "modificado" => "not-a-date" } }
  expect("does not produce an external version") do |events|
    events.length == 1 &&
      events.first.get("[@metadata][external_version]").nil? &&
      events.first.get("tags").include?("_invalid_external_version")
  end
end
