// SOP-Hub branded guide template.
//
// Data contract: the server writes data.json next to this file and passes the
// theme name with `--input theme=<clean|bold|minimal>`. Typst owns every colour,
// font and layout decision; the server only supplies data and image files.
// All user text arrives as JSON strings, so it is shown literally and can never
// be interpreted as Typst markup.
//
// data.json shape (see services/typstExport.ts):
//   { title, description, generatedOn,
//     brand: { companyName, accent, footerText, logo|null, coverPage, toc },
//     steps: [ { title, instruction, image|null } ] }

#let data = json("data.json")
#let brand = data.brand
#let theme = sys.inputs.at("theme", default: "clean")

#let accent = rgb(brand.accent)
#let ink = rgb("#1a1a1a")
#let muted = rgb("#666666")
#let is-bold = theme == "bold"
#let is-minimal = theme == "minimal"
#let heading-color = if is-minimal { ink } else { accent }

#set document(
  title: data.title,
  author: if brand.companyName == "" { () } else { brand.companyName },
)
#set text(font: ("Liberation Sans", "DejaVu Sans"), size: 11pt, fill: ink, lang: "en")
#set par(leading: 0.7em, spacing: 1em)
#set heading(numbering: none)

#set page(
  paper: "us-letter",
  margin: (x: 2cm, top: 2.2cm, bottom: 2.4cm),
  footer: context {
    set text(size: 9pt, fill: muted)
    line(length: 100%, stroke: 0.5pt + luma(220))
    v(-0.2em)
    grid(
      columns: (1fr, auto),
      brand.footerText,
      counter(page).display("1"),
    )
  },
)

#show heading.where(level: 1): it => {
  v(1.4em, weak: true)
  block(breakable: false, below: 0.7em, width: 100%)[
    #if is-bold {
      block(fill: accent.lighten(88%), inset: (x: 10pt, y: 7pt), radius: 4pt, width: 100%)[
        #text(size: 15pt, weight: "bold", fill: heading-color)[#it.body]
      ]
    } else {
      text(size: 15pt, weight: "bold", fill: heading-color)[#it.body]
      v(-0.5em)
      line(length: 100%, stroke: 0.6pt + (if is-minimal { luma(200) } else { accent.lighten(55%) }))
    }
  ]
}

// Frame a screenshot with a thin border.
#let framed(img) = box(stroke: 0.6pt + luma(210), radius: 4pt, clip: true, img)

// Scale a screenshot to the page width, but never taller than 14 cm, so tall
// phone screenshots cannot overflow the page.
#let shot(path) = layout(size => {
  let natural = measure(image(path))
  if natural.height * (size.width / natural.width) > 14cm {
    align(center, framed(image(path, height: 14cm)))
  } else {
    framed(image(path, width: 100%))
  }
})

// Keep a short step (heading, text and screenshot) on one page when it fits.
#let step-block(keep, body) = if keep {
  block(breakable: false, width: 100%, body)
} else {
  body
}

// ---- Cover page ----
#if brand.coverPage {
  page(
    margin: 2.5cm,
    footer: none,
    fill: if is-bold { accent } else { white },
  )[
    #set text(fill: if is-bold { white } else { ink })
    #if brand.logo != none [
      #image(brand.logo, height: 2.2cm, fit: "contain")
    ]
    #v(1fr)
    #block(width: 100%)[
      #text(size: 30pt, weight: "bold", fill: if is-bold { white } else { heading-color })[#data.title]
      #v(0.6em)
      #if not is-bold and not is-minimal {
        line(length: 3cm, stroke: 2pt + accent)
        v(0.6em)
      }
      #text(size: 13pt, fill: if is-bold { white.darken(5%) } else { muted })[#data.description]
    ]
    #v(2fr)
    #text(size: 10pt, fill: if is-bold { white } else { muted })[
      #if brand.companyName != "" [#brand.companyName \ ]
      #data.generatedOn
    ]
  ]
  counter(page).update(1)
}

// ---- Title block (when there is no cover page) ----
#if not brand.coverPage [
  #if brand.logo != none [
    #image(brand.logo, height: 1.6cm, fit: "contain")
    #v(0.6em)
  ]
  #text(size: 24pt, weight: "bold", fill: heading-color)[#data.title]
  #v(0.3em)
  #text(size: 12pt, fill: muted)[#data.description]
  #v(0.6em)
]

// ---- Table of contents ----
#if brand.toc and data.steps.len() > 0 {
  outline(title: [Contents], depth: 1)
  pagebreak()
}

// ---- Steps ----
#for (i, s) in data.steps.enumerate() {
  let keep = s.instruction.len() < 500 and s.instruction.split("\n").len() <= 8
  step-block(keep)[
    #heading(level: 1)[Step #(i + 1): #s.title]

    #for line in s.instruction.split("\n") [
      #if line.trim() != "" [#line #parbreak()]
    ]

    #if s.image != none [
      #shot(s.image)
    ]
  ]
}
