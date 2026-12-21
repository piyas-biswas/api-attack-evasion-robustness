SQLI_PATTERN = (r"\bunion\b.{0,20}\bselect\b"
                r"|\bselect\b.{0,60}\bfrom\b"
                r"|\b(?:and|or)\b\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+"
                r"|['\"]\s*(?:or|and)\b"
                r"|\bwaitfor\b\s+delay\b"
                r"|\bsleep\s*\("
                r"|\b(?:drop|insert|delete|update)\b\s+(?:table|into|from)\b"
                r"|;\s*--|'\s*--")
XSS_PATTERN = (r"<script|javascript:|onerror\s*=|onload\s*=|onmouseover\s*="
               r"|<img|<iframe|<svg|alert\s*\(")