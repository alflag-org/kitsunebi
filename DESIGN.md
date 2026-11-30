# Design

## Direction

Operators work in a dark-gray workspace. Keep the navigation and tables compact. Use brighter surfaces for table headers and selected rows, and a darker inset for fields, file contents, and console output.

## Color

Use the shared tokens in `web/src/styles.css`. The canvas is graphite (`#191a1c`) with charcoal panels (`#222326`) and off-white text (`#eceef1`). Use pale blue (`#a5c1ea`) for links, primary actions, focus rings, and selection indicators. Pair status colors with text. Native controls follow the dark color scheme. Maintain WCAG AA contrast.

## Typography

Use one system humanist sans family (`ui-sans-serif, system-ui, sans-serif`) with a fixed rem scale. Headings are compact and sentence case. Tabular numerals are used for counts, timestamps, and identifiers. Body copy stays readable at 65–75ch.

## Layout

Desktop uses a persistent left navigation and a bounded content area. Tablet uses master/detail. Mobile uses a drawer and single column without hiding core functions. Prefer tables, dividers, and definition lists over nested cards. Use 44px controls, `:focus-visible`, semantic landmarks, and a skip link.

## Components

Start the sidebar with navigation. Use a single page heading and place search and filters above their table. Put retry controls next to failed reads. Show operator-facing fields by default and keep identifiers in an explicit disclosure. Reserve explanatory copy for decisions, errors, and recovery.

Shared primitives include navigation, status badges with text, data tables, detail rows, empty/error/loading states, change-session headers, and a danger confirmation dialog. Mutation controls always identify the target, impact, rollback availability, and request state.

## Motion

State-only transitions use 150–250ms and never gate content. Respect `prefers-reduced-motion: reduce` by removing transitions. No decorative parallax, bounce, or continuous animation.
