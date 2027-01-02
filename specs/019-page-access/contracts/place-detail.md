# Contract: the detail of a row of the attempts on Azure

Opened by a click on a row, or by Enter or Space on a row that has the focus. Made from one place of the last answer
of `GET /api/azure-places`. The page asks nothing for it.

## The lines, in order

| Line | From | Shown when |
|---|---|---|
| Not current | `azStale`, or `azSilent` for its watch | when the page can no longer read the places, or the watch stopped answering |
| The place | `address`, or `city`, `state`, `country` (`azName`) | always |
| The level | `severity`, in the page's words | always |
| The rule | `rule` through `azRule` | always; a rule the page does not know is shown as its name, escaped |
| How many | `count` through `azCountOf`, with what it counts | always |
| Counted together | `together` | only when true |
| First, last | `first`, `last` | each only when it is a date |
| The watch | `watch`, as the answer gives it to this person | always |
| The kind of place | `kind` and where the mark is: an address (`azPrecise`); a city, because the log hides the address (`azWideCity`); the middle of the country (`azWideCountry`); no position (`azNoSpot`) | always |
| The regions of what was tried | `regions[].city`, `.country`, `.region` | when there is one; `regionUnknown` says that it is not known |
| The verdict of the release scan | the field of specification 018 | only when the answer has it and its value is one the page knows |
| What to do | `azDo[rule]` | only for a rule the page knows |

A line whose fact is missing is left out: no empty label.

## The words of "what to do" (English; Italian beside them in the page)

| Rule | Words |
|---|---|
| `refused-sql-logins` | Do you know this address? Refused logins say that it does not pass, not that the password holds. If it is not yours, look in the watch's report whether one of these accounts also got in. |
| `exploring-requests` | Someone is trying functions that ask for credentials. Check who owns those functions and whether any should answer without credentials. A country or a city is everyone there: only an address can be named as yours. |
| `request-sql-injection` | A request carried an SQL injection. Read the application's and the database's logs at these times, and have the function check its input whatever the outcome. |

A test compares the rules that have words with `CloudPlaces`' rules: each has words in both languages, and no other.

## Never in the detail, and never asked for it

A path, a fragment of a request, an account name, a program or function name, the name of a component. The answer
does not carry them, and the detail adds no request that could.

## For each role

The detail shows one place of the answer that person already received. A viewer gets the public view: the watch by
its folder's name, no address inside a network, the sources not watched counted and not named.

## Behaviour

- The row has `tabindex="0"` and `role="button"`. The detail has `role="dialog"` and `aria-modal="true"`; the focus
  moves to its close button and returns to the row.
- Escape, the close button or a click outside closes it.
- The detail opens on the row that was chosen, and the focus returns to that same row. At each refresh the place is
  looked for again by its key and, among places that share it, by its first time
  ([data-model.md](../data-model.md)). Found: the detail is drawn again. Not found: it stays open with the lines it
  had, and says that the place is no longer in the period.
- When the places can no longer be read, or the watch of the place stops answering, the detail stays open with the
  lines it had and says so (`azStale`, `azSilent`), not that the place is out of the period.
- Every value is written through `esc()`. Markup in a city is text.
- A change of language draws the open detail again.
