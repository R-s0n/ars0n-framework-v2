-- 0022_screenshot_pages.sql: the screenshot tool no longer has a "Hosts per batch" setting, because it
-- did nothing, and its pages at once stop at 20. A saved value outside that could not be saved again.

UPDATE wildcard_tool_settings
   SET settings = settings - 'bulkSize'
 WHERE tool = 'nuclei-screenshot' AND settings ? 'bulkSize';

UPDATE wildcard_tool_settings
   SET settings = jsonb_set(settings, '{concurrency}', '20')
 WHERE tool = 'nuclei-screenshot'
   AND jsonb_typeof(settings->'concurrency') = 'number'
   AND (settings->>'concurrency')::numeric > 20;
