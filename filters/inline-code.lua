-- Add optional line breaks to long tokens in plain inline code. A <wbr>
-- creates a layout opportunity without adding a character to copied text.
local min_length = 14
local plain = pandoc.Attr()

local function escape(s)
  return (s:gsub("&", "&amp;"):gsub("<", "&lt;"):gsub(">", "&gt;"))
end

local function wrap_token(token)
  if utf8.len(token) < min_length then return escape(token) end

  local parts, start = {}, 1
  for i, sep in token:gmatch("()([_/,.(>:])") do
    local prev, next_char = token:sub(i - 1, i - 1), token:sub(i + 1, i + 1)
    local boundary =
      (sep == "_" and prev:match("%w")) or
      (sep == "/" and prev ~= "/") or
      (sep == "." and prev:match("%w") and next_char:match("[%a_]") and not token:find("/", 1, true)) or
      (sep == ">" and prev == "-") or
      (sep == ":" and prev == ":") or
      sep == "," or sep == "("

    -- Keep leading underscores, short suffixes, and empty parentheses intact.
    if boundary and next_char:match("[%w_]") and i >= 3 and #token - i >= 3 then
      parts[#parts + 1] = escape(token:sub(start, i))
      start = i + 1
    end
  end
  parts[#parts + 1] = escape(token:sub(start))
  return table.concat(parts, "<wbr>")
end

function Code(code)
  -- Leave attributed code (including syntax highlighting) to Pandoc.
  if not FORMAT:match("html") or code.attr ~= plain then return end
  local html = code.text:gsub("%S+", wrap_token)
  -- Browsers can break after a hyphen even in short tokens without <wbr>.
  local protected, arrows = html:gsub("%-&gt;", '<span class="code-arrow">-&gt;</span>')
  if arrows > 0 or html:find("<wbr>", 1, true) then
    return pandoc.RawInline("html", "<code>" .. protected .. "</code>")
  end
end
