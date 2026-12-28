-- filters/snippet.lua
-- This Quarto/Pandoc filter extracts marked regions from source files and
-- puts each snippet's source location and description in the book margin.
--
-- Example:
-- ```{.c snippet="code/ch01/knock_bpf.c" region="raw-bytecode"
--        location="code/ch01/knock_bpf.c · main()"
--        note="Build two 64-bit eBPF instructions by hand"}
-- ```
--
-- Source markers are omitted from the rendered output:
--   //> snippet: raw-bytecode
--   ... source code ...
--   //< snippet: raw-bytecode
-- Omit region to include the entire file without the markers.

local function snippet_caption(location, note)
  -- Use ordinary Code nodes so the inline filter can wrap long paths.
  local file, symbol = location:match("^(.-) · (.+)$")
  local lines = { pandoc.Code(file or location) }
  if symbol then
    table.insert(lines, pandoc.Space())
    table.insert(lines, pandoc.Code(symbol))
  end
  if note and note ~= "" then
    table.insert(lines, pandoc.Space())
    table.insert(lines, pandoc.Span(pandoc.Str(note), pandoc.Attr("", { "crafting-snippet-note" })))
  end
  return pandoc.Div(pandoc.Plain(lines), pandoc.Attr("", { "column-margin", "crafting-snippet-caption" }))
end

local function is_marker_line(line)
  return line:match("^%s*//>%s*snippet:%s*(.-)%s*$") ~= nil
      or line:match("^%s*//<%s*snippet:%s*(.-)%s*$") ~= nil
      or line:match("^%s*#>%s*snippet:%s*(.-)%s*$") ~= nil
      or line:match("^%s*#<%s*snippet:%s*(.-)%s*$") ~= nil
end

local function match_start_marker(line)
  return line:match("^%s*//>%s*snippet:%s*(.-)%s*$")
      or line:match("^%s*#>%s*snippet:%s*(.-)%s*$")
end

local function match_end_marker(line)
  return line:match("^%s*//<%s*snippet:%s*(.-)%s*$")
      or line:match("^%s*#<%s*snippet:%s*(.-)%s*$")
end

local function dedent(lines)
  local min_indent = nil
  for _, line in ipairs(lines) do
    if line:match("%S") then
      local spaces = #(line:match("^( *)") or "")
      if min_indent == nil or spaces < min_indent then
        min_indent = spaces
      end
    end
  end
  if not min_indent or min_indent == 0 then
    return lines
  end
  local out = {}
  for _, line in ipairs(lines) do
    if line:match("%S") then
      table.insert(out, line:sub(min_indent + 1))
    else
      table.insert(out, "")
    end
  end
  return out
end

local function trim_blank_edges(lines)
  while #lines > 0 and not lines[1]:match("%S") do
    table.remove(lines, 1)
  end
  while #lines > 0 and not lines[#lines]:match("%S") do
    table.remove(lines, #lines)
  end
  return lines
end

local function resolve_path(relpath)
  -- Quarto may render from the project root or a chapter's subdirectory.
  local candidates = {
    relpath,
    "../" .. relpath,
    "../../" .. relpath,
    "../../../" .. relpath,
  }
  local proj_dir = os.getenv("QUARTO_PROJECT_DIR")
  if proj_dir and proj_dir ~= "" then
    table.insert(candidates, 1, proj_dir .. "/" .. relpath)
  end
  for _, p in ipairs(candidates) do
    local f = io.open(p, "r")
    if f then
      local content = f:read("*a")
      f:close()
      return content, p
    end
  end
  error("[snippet.lua] 无法找到源码文件: " .. relpath)
end

local function extract_snippet(content, region, do_dedent)
  local lines = {}
  -- Normalize Windows line endings before matching markers.
  content = content:gsub("\r\n", "\n")
  local in_region = (region == nil or region == "")
  local found = in_region

  for line in (content .. "\n"):gmatch("(.-)\n") do
    if region and region ~= "" then
      local s = match_start_marker(line)
      local e = match_end_marker(line)
      if s == region then
        in_region = true
        found = true
      elseif e == region then
        in_region = false
      elseif in_region and not is_marker_line(line) then
        table.insert(lines, line)
      end
    else
      if not is_marker_line(line) then
        table.insert(lines, line)
      end
    end
  end

  if not found then
    error("[snippet.lua] 未找到指定锚点 region='" .. tostring(region) .. "'")
  end

  lines = trim_blank_edges(lines)
  if do_dedent then
    lines = dedent(lines)
  end
  return table.concat(lines, "\n")
end

function CodeBlock(cb)
  local snippet_path = cb.attributes["snippet"]
  if not snippet_path then
    return nil
  end

  local region = cb.attributes["region"]
  local location = cb.attributes["location"] or snippet_path
  local note = cb.attributes["note"]
  local do_dedent = (cb.attributes["dedent"] ~= "false")

  local content = resolve_path(snippet_path)
  local code_text = extract_snippet(content, region, do_dedent)

  -- Remove filter-specific attributes before rendering the code block.
  local new_attrs = {}
  for k, v in pairs(cb.attributes) do
    if k ~= "snippet" and k ~= "region" and k ~= "location" and k ~= "note" and k ~= "dedent" then
      new_attrs[k] = v
    end
  end
  local new_cb = pandoc.CodeBlock(code_text, pandoc.Attr(cb.identifier, cb.classes, new_attrs))

  if FORMAT:match("html") then
    return pandoc.Div(
      { snippet_caption(location, note), new_cb },
      pandoc.Attr("", { "crafting-snippet" })
    )
  end

  return new_cb
end
