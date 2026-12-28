-- The book supplies its own numbers. Mark them for styling without changing
-- the heading text, section identifiers, or Quarto's numbering settings.
if not FORMAT:match("html") then return {} end

local function keep_together(right)
  local b = right.t == "Str" and right.text or ""
  return b == "→" or b == "&" or b:match("^%d+[:.]?$")
end

local function format_heading(inlines, chapter)
  local first = inlines[1]
  if not first or first.t ~= "Str" then return inlines end
  local number = chapter and "^A?%d+%.$" or "^A?%d+%.[%d.]*%d$"
  local numbered = first.text:match(number)
  if numbered then
    inlines[1] = pandoc.Span({first}, {class = "heading-number"})
  end

  -- Bind trailing symbols to the previous word, e.g. "Ring 0 →" and "Map →".
  -- Keep the original Space nodes so links and copied text stay unchanged.
  local result = pandoc.Inlines{}
  local i = 1
  while i <= #inlines do
    local last = i
    while last + 2 <= #inlines and inlines[last + 1].t == "Space"
        and ((last == 1 and numbered) or keep_together(inlines[last + 2])) do
      last = last + 2
    end
    local word = inlines[i]
    if last > i or (word.t == "Str" and word.text:match("%a%-%a")) then
      result:insert(pandoc.Span({table.unpack(inlines, i, last)}, {class = "heading-unit"}))
    else
      result:insert(inlines[i])
    end
    i = last + 1
  end
  return result
end

function Span(span)
  if span.classes:includes("chapter-title") then
    span.content = format_heading(span.content, true)
    return span
  end
end

function Header(header)
  if header.level <= 3 then
    header.content = format_heading(header.content, false)
    return header
  end
end
