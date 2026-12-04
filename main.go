// Brouette — migration d'un serveur de fichiers : inventaire des partages et
// des ACL (lecture seule), plan éditable, copie robocopy qui conserve les
// ACL sans jamais supprimer sur la destination, comparaison, bascule des
// partages sous garde-fou avec annulation.
package main

import (
	"context"
	"embed"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/maxb1906/brouette/internal/plan"
	"github.com/maxb1906/brouette/internal/robo"
	"github.com/maxb1906/brouette/internal/sddl"
	"github.com/maxb1906/brouette/internal/share"
	"github.com/maxb1906/brouette/internal/walk"
	"github.com/maxb1906/socle/v2/cli"
	i18n "github.com/maxb1906/socle/v2/i18n/named"
	"github.com/maxb1906/socle/v2/safety"
	"github.com/maxb1906/socle/v2/suite"
	"github.com/maxb1906/socle/v2/winutil"
)

var version = "dev"

//go:embed locales/*.json
var locales embed.FS

// Points d'injection pour les tests.
var (
	shares   = share.System
	robocopy = func(ctx context.Context, args []string) (int, error) {
		cmd := exec.CommandContext(ctx, "robocopy.exe", args...)
		winutil.HideWindow(cmd)
		err := cmd.Run()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode(), nil
		}
		return 0, err
	}
	readACL = runtime.GOOS == "windows"
)

const stateFile = "etat-bascule.json"

func t3(fr, nl, en string) suite.Text { return suite.T3(fr, nl, en) }

var planFlag = cli.FlagSpec{Name: "plan", Kind: "string", Desc: t3("plan de migration (plan.yaml)", "migratieplan (plan.yaml)", "migration plan (plan.yaml)")}

func newTool() *cli.Tool {
	t := &cli.Tool{
		Name: "brouette", Title: t3("Brouette", "Brouette", "Brouette"), Version: version, Schema: "brouette/1", Writes: true,
		Bundle: cli.NewBundle(i18n.Sub(locales, "locales")),
		Suite: &cli.SuiteSpec{Domain: "migration", Scope: suite.ScopeMachine, Profiles: []cli.SuiteProfile{{
			Profile: suite.Profile{ID: "inventaire", Label: t3("Inventaire des partages et des ACL", "Inventaris van shares en ACL's", "Shares and ACL inventory"),
				Admin: suite.AdminRequired, DurationS: 600, Params: map[string]any{"source": "", "racine_destination": `D:\Partages`},
				Footprint: t3("Lecture seule : partages, arborescences et descripteurs de sécurité.", "Alleen lezen: shares, mappen en beveiligingsdescriptoren.", "Read-only: shares, trees and security descriptors.")},
			Command: "inventaire",
			Args: func(r *suite.Request) []string {
				return []string{r.Param("source", ""), "--dest-root", r.Param("racine_destination", `D:\Partages`)}
			},
		}}},
	}
	destRoot := cli.FlagSpec{Name: "dest-root", Kind: "string", Desc: t3(`racine prévue sur la destination (défaut D:\Partages)`, `geplande root op de bestemming (standaard D:\Partages)`, `planned destination root (default D:\Partages)`)}
	t.Commands = []*cli.Command{
		{Name: "inventaire", Args: `<\\serveur | \\serveur\partage | dossier>`, Output: true, Risk: cli.RiskNone, Admin: suite.AdminRequired, Flags: []cli.FlagSpec{destRoot}, Run: runInventory,
			Desc: t3("Inventaire de la source : volumétrie, ACL à risque, chemins longs, noms invalides", "Inventaris van de bron: volume, risicovolle ACL's, lange paden, ongeldige namen", "Source inventory: volume, risky ACLs, long paths, invalid names")},
		{Name: "plan", Args: `<\\serveur | \\serveur\partage> <racine destination>`, Output: true, Risk: cli.RiskNone, Admin: suite.AdminRecommended, Run: runPlan,
			Desc: t3("Produit le plan de migration éditable (artefacts\\plan.yaml)", "Maakt het bewerkbare migratieplan (artefacts\\plan.yaml)", "Produces the editable migration plan (artefacts\\plan.yaml)")},
		{Name: "copie", Output: true, Writes: true, Risk: cli.RiskMedium, Admin: suite.AdminRequired, Run: runCopy,
			Flags: []cli.FlagSpec{planFlag, {Name: "threads", Kind: "int", Desc: t3("fils robocopy (défaut 16)", "robocopy-threads (standaard 16)", "robocopy threads (default 16)")}},
			Desc:  t3("Copie avec ACL (robocopy, jamais de suppression ; relançable)", "Kopie met ACL's (robocopy, nooit verwijderen; herstartbaar)", "Copy with ACLs (robocopy, never deletes; restartable)")},
		{Name: "compare", Output: true, Risk: cli.RiskNone, Admin: suite.AdminRequired, Flags: []cli.FlagSpec{planFlag}, Run: runCompare,
			Desc: t3("Compare source et destination (fichiers, tailles, dates, ACL)", "Vergelijkt bron en bestemming (bestanden, groottes, datums, ACL's)", "Compares source and destination (files, sizes, dates, ACLs)")},
		{Name: "bascule", Output: true, Writes: true, Risk: cli.RiskHigh, Admin: suite.AdminRequired, Run: runCutover,
			Flags: []cli.FlagSpec{planFlag, {Name: "source-readonly", Kind: "bool", Desc: t3("passer les partages source en lecture seule", "bronshares alleen-lezen maken", "make source shares read-only")}},
			Desc:  t3("Crée les partages sur ce serveur (destination) ; option source en lecture seule", "Maakt de shares op deze server (bestemming); optie bron alleen-lezen", "Creates the shares on this server (destination); option read-only source")},
		{Name: "undo", Args: "<dossier d'une bascule>", Output: true, Writes: true, Risk: cli.RiskMedium, Admin: suite.AdminRequired, Run: runUndo,
			Desc: t3("Annule une bascule (partages créés retirés, droits source rétablis)", "Maakt een overschakeling ongedaan", "Undoes a cutover (created shares removed, source rights restored)")},
	}
	return t
}

// splitUNC : \\SRV → (\\SRV, ""), \\SRV\Partage\x → (\\SRV, Partage).
func splitUNC(p string) (server, name string) {
	if !strings.HasPrefix(p, `\\`) {
		return "", ""
	}
	parts := strings.Split(strings.TrimPrefix(p, `\\`), `\`)
	server = `\\` + parts[0]
	if len(parts) > 1 {
		name = parts[1]
	}
	return
}

type source struct{ name, path, sddl, remark, local string }

func sources(arg string) ([]source, error) {
	if arg == "" {
		return nil, errors.New(`source requise (\\serveur, \\serveur\partage ou dossier)`)
	}
	srv, name := splitUNC(arg)
	if srv != "" && name == "" {
		list, err := shares().List(srv)
		if err != nil {
			return nil, err
		}
		var out []source
		for _, s := range list {
			if !s.Special() {
				out = append(out, source{name: s.Name, path: srv + `\` + s.Name, sddl: s.SDDL, remark: s.Remark, local: s.Path})
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
		return out, nil
	}
	s := source{name: filepath.Base(strings.TrimRight(arg, `\/`)), path: arg}
	if srv != "" {
		s.name = name
		if sh, err := shares().Get(srv, name); err == nil {
			s.sddl, s.remark, s.local = sh.SDDL, sh.Remark, sh.Path
		}
	}
	return []source{s}, nil
}

func walkOpts() walk.Options {
	o := walk.Options{}
	if readACL {
		o.SDDL = shares().FileSDDL
	}
	return o
}

type shareStats struct {
	Name, Path                                  string
	Files, Dirs                                 int
	Bytes                                       int64
	Protected, Deny, BroadWrite, Long, BadNames int
	Unresolved                                  []string
	Errors                                      int
	ShareBroadWrite                             []string
}

func runInventory(c *cli.Context) (*cli.Outcome, error) {
	arg := ""
	if len(c.Opts.Args) > 0 {
		arg = c.Opts.Args[0]
	}
	if arg == "" {
		return &cli.Outcome{Status: suite.StatusWarn, Gaps: []suite.Gap{{Reason: suite.GapSkipped, Impact: t3("Aucune source fournie (paramètre « source »).", "Geen bron opgegeven (parameter „source”).", "No source given (\"source\" parameter).")}},
			Summary: []suite.Text{t3("Aucune source.", "Geen bron.", "No source.")}}, nil
	}
	srcs, err := sources(arg)
	if err != nil {
		return nil, err
	}
	root := c.Opts.String("dest-root")
	if root == "" {
		root = `D:\Partages`
	}
	oc := &cli.Outcome{Profile: "inventaire"}
	var stats []shareStats
	var csvRows [][]string
	resolver := shares().Resolve
	for i, s := range srcs {
		c.Progress(100*i/len(srcs), s.name)
		c.Logf("→ %s", s.path)
		tr := walk.Walk(c, s.path, walkOpts())
		st := shareStats{Name: s.name, Path: s.path, Files: tr.Files, Dirs: tr.Dirs, Bytes: tr.Bytes, Errors: len(tr.Errors)}
		unres := map[string]bool{}
		for rel, e := range tr.Entries {
			var probs []string
			if p := walk.NameProblem(filepath.Base(rel)); p != "" && rel != "." {
				st.BadNames++
				probs = append(probs, p)
			}
			if e.SDDL != "" {
				a := sddl.Analyze(sddl.Parse(e.SDDL), resolver)
				if a.Protected && e.Dir {
					st.Protected++
					probs = append(probs, "héritage rompu")
				}
				if a.Deny {
					st.Deny++
					probs = append(probs, "refus explicite")
				}
				if len(a.BroadWrite) > 0 {
					st.BroadWrite++
					probs = append(probs, "écriture pour "+strings.Join(a.BroadWrite, ","))
				}
				for _, u := range a.Unresolved {
					unres[u] = true
				}
				if len(a.Unresolved) > 0 {
					probs = append(probs, "SID non résolu "+strings.Join(a.Unresolved, ","))
				}
			}
			if len(probs) > 0 && len(csvRows) < 50000 {
				csvRows = append(csvRows, []string{s.name, rel, strings.Join(probs, " ; ")})
			}
		}
		st.Long = len(walk.LongPaths(tr, filepath.Join(root, s.name), 260))
		for u := range unres {
			st.Unresolved = append(st.Unresolved, u)
		}
		sort.Strings(st.Unresolved)
		if s.sddl != "" {
			st.ShareBroadWrite = sddl.Analyze(sddl.Parse(s.sddl), nil).BroadWrite
		}
		stats = append(stats, st)
		oc.Findings = append(oc.Findings, statFindings(st)...)
		if tr.Partial {
			oc.Status = suite.StatusPartial
		}
	}
	if len(csvRows) > 0 {
		writeCSV(c, "anomalies.csv", []string{"partage", "chemin", "anomalies"}, csvRows)
	}
	var tot int64
	files := 0
	for _, s := range stats {
		tot += s.Bytes
		files += s.Files
	}
	if oc.Status == "" && len(oc.Findings) > 0 {
		oc.Status = suite.StatusWarn
		for _, f := range oc.Findings {
			if f.Severity == suite.SevHigh {
				oc.Status = suite.StatusFail
			}
		}
	}
	oc.Data = stats
	oc.Summary = []suite.Text{t3(fmt.Sprintf("%d partage(s), %d fichier(s), %s.", len(stats), files, human(tot)), fmt.Sprintf("%d share(s), %d bestand(en), %s.", len(stats), files, human(tot)), fmt.Sprintf("%d share(s), %d file(s), %s.", len(stats), files, human(tot)))}
	oc.Report = inventoryDoc(stats)
	return oc, nil
}

func statFindings(s shareStats) []suite.Finding {
	var f []suite.Finding
	add := func(id string, sev suite.Severity, fr, nl, en string) {
		f = append(f, suite.Finding{ID: id + "." + s.Name, Severity: sev, Title: t3(s.Name+" : "+fr, s.Name+": "+nl, s.Name+": "+en), Ref: "artefacts/anomalies.csv"})
	}
	if len(s.ShareBroadWrite) > 0 {
		add("share.broad_write", suite.SevHigh, "partage ouvert en écriture à "+strings.Join(s.ShareBroadWrite, ","), "share schrijfbaar voor "+strings.Join(s.ShareBroadWrite, ","), "share writable by "+strings.Join(s.ShareBroadWrite, ","))
	}
	if s.BroadWrite > 0 {
		add("acl.broad_write", suite.SevMedium, fmt.Sprintf("%d élément(s) modifiables par un groupe très large", s.BroadWrite), fmt.Sprintf("%d item(s) wijzigbaar door een zeer brede groep", s.BroadWrite), fmt.Sprintf("%d item(s) writable by a very broad group", s.BroadWrite))
	}
	if len(s.Unresolved) > 0 {
		add("acl.orphan_sid", suite.SevMedium, fmt.Sprintf("%d SID orphelin(s) dans les ACL (comptes supprimés)", len(s.Unresolved)), fmt.Sprintf("%d verweesde SID('s) in de ACL's", len(s.Unresolved)), fmt.Sprintf("%d orphaned SID(s) in ACLs", len(s.Unresolved)))
	}
	if s.Long > 0 {
		add("path.too_long", suite.SevMedium, fmt.Sprintf("%d chemin(s) de plus de 260 caractères sur la destination", s.Long), fmt.Sprintf("%d pad/paden langer dan 260 tekens op de bestemming", s.Long), fmt.Sprintf("%d path(s) longer than 260 characters at the destination", s.Long))
	}
	if s.BadNames > 0 {
		add("name.invalid", suite.SevLow, fmt.Sprintf("%d nom(s) à risque (réservés, point final, caractères)", s.BadNames), fmt.Sprintf("%d riskante na(a)m(en)", s.BadNames), fmt.Sprintf("%d risky name(s)", s.BadNames))
	}
	if s.Deny > 0 || s.Protected > 0 {
		add("acl.special", suite.SevInfo, fmt.Sprintf("%d dossier(s) à héritage rompu, %d refus explicite(s) (conservés par la copie)", s.Protected, s.Deny), fmt.Sprintf("%d map(pen) met verbroken overerving, %d expliciete weigering(en)", s.Protected, s.Deny), fmt.Sprintf("%d folder(s) with broken inheritance, %d explicit deny(ies)", s.Protected, s.Deny))
	}
	if s.Errors > 0 {
		add("walk.errors", suite.SevMedium, fmt.Sprintf("%d élément(s) illisibles", s.Errors), fmt.Sprintf("%d onleesbare item(s)", s.Errors), fmt.Sprintf("%d unreadable item(s)", s.Errors))
	}
	return f
}

func writeCSV(c *cli.Context, name string, head []string, rows [][]string) {
	p, err := c.Out.Artefact(name)
	if err != nil {
		return
	}
	f, err := os.Create(p)
	if err != nil {
		return
	}
	defer f.Close()
	f.WriteString("\xEF\xBB\xBF")
	w := csv.NewWriter(f)
	w.Comma = ';'
	w.Write(head)
	w.WriteAll(rows)
}

func human(n int64) string {
	switch {
	case n >= 1e12:
		return fmt.Sprintf("%.2f To", float64(n)/1e12)
	case n >= 1e9:
		return fmt.Sprintf("%.1f Go", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1f Mo", float64(n)/1e6)
	}
	return fmt.Sprintf("%d o", n)
}

func runPlan(c *cli.Context) (*cli.Outcome, error) {
	if len(c.Opts.Args) != 2 {
		return nil, errors.New(`attendu : brouette plan <\\serveur> <racine destination>`)
	}
	srcs, err := sources(c.Opts.Args[0])
	if err != nil {
		return nil, err
	}
	srv, _ := splitUNC(c.Opts.Args[0])
	p := &plan.Plan{Version: 1, Server: srv, Destination: c.Opts.Args[1]}
	for _, s := range srcs {
		p.Shares = append(p.Shares, plan.Share{Name: s.name, Source: s.path, Dest: filepath.Join(c.Opts.Args[1], s.name), DestShare: s.name, ShareSDDL: s.sddl, Remark: s.remark, SourcePath: s.local})
	}
	b, err := p.Marshal()
	if err != nil {
		return nil, err
	}
	path, err := c.Out.Artefact("plan.yaml")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return nil, err
	}
	return &cli.Outcome{Profile: "plan", Data: p, Text: string(b),
		Summary: []suite.Text{t3(fmt.Sprintf("Plan de %d partage(s) : %s", len(p.Shares), path), fmt.Sprintf("Plan voor %d share(s): %s", len(p.Shares), path), fmt.Sprintf("Plan for %d share(s): %s", len(p.Shares), path))}}, nil
}

func loadPlan(c *cli.Context) (*plan.Plan, error) {
	f := c.Opts.String("plan")
	if f == "" {
		return nil, errors.New("--plan <plan.yaml> requis (« brouette plan »)")
	}
	return plan.Load(f)
}

func confirmApply(c *cli.Context) safety.Confirmer {
	return safety.ConfirmFunc(func(context.Context, safety.Summary) (bool, error) { return c.Apply(), nil })
}

func runCopy(c *cli.Context) (*cli.Outcome, error) {
	p, err := loadPlan(c)
	if err != nil {
		return nil, err
	}
	oc := &cli.Outcome{Profile: "copie"}
	results := map[string]robo.Result{}
	pl := safety.New("brouette", "Copie des partages")
	pl.StopOnError = false
	for _, s := range p.Active() {
		s := s
		log, err := c.Out.Artefact("robocopy-" + safe(s.Name) + ".log")
		if err != nil {
			return nil, err
		}
		args := robo.Args(s.Source, s.Dest, log, c.Opts.Int("threads", 16))
		pl.Add(safety.Action{ID: "copie." + s.Name, Description: "Copier " + s.Source + " → " + s.Dest + " (ACL conservées, aucune suppression)",
			Target: "robocopy " + winutil.JoinArgs(args), NeedsAdmin: true,
			Run: func(ctx context.Context) error {
				code, err := robocopy(ctx, args)
				if err != nil {
					return err
				}
				r := robo.Interpret(code)
				results[s.Name] = r
				if !r.OK {
					return fmt.Errorf("%s : robocopy %d, %s", s.Name, code, r.Label)
				}
				return nil
			}})
	}
	res, runErr := safety.Execute(c, pl, confirmApply(c), nil)
	oc.Journal = res.Entries
	oc.Data = results
	if errors.Is(runErr, safety.ErrRefused) {
		oc.Text = res.Summary.Text()
		oc.Summary = []suite.Text{t3(fmt.Sprintf("Simulation : %d partage(s) seraient copiés (relancer avec --apply).", len(pl.Actions)), fmt.Sprintf("Simulatie: %d share(s) zouden worden gekopieerd.", len(pl.Actions)), fmt.Sprintf("Simulation: %d share(s) would be copied.", len(pl.Actions)))}
		return oc, nil
	}
	for name, r := range results {
		if !r.OK {
			oc.Findings = append(oc.Findings, suite.Finding{ID: "copy.failed." + name, Severity: suite.SevHigh, Ref: "artefacts/robocopy-" + safe(name) + ".log",
				Title: t3(name+" : "+r.Label, name+": kopie onvolledig", name+": copy incomplete")})
		}
	}
	if res.Failed > 0 {
		oc.Status = suite.StatusFail
	}
	if c.Err() != nil {
		oc.Status = suite.StatusPartial
	}
	oc.Summary = []suite.Text{t3(fmt.Sprintf("%d partage(s) copié(s), %d en échec. Vérifier : brouette compare.", res.Done, res.Failed), fmt.Sprintf("%d share(s) gekopieerd, %d mislukt.", res.Done, res.Failed), fmt.Sprintf("%d share(s) copied, %d failed.", res.Done, res.Failed))}
	return oc, nil
}

func safe(s string) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune(`<>:"/\|?* `, r) {
			return '_'
		}
		return r
	}, s)
}

func runCompare(c *cli.Context) (*cli.Outcome, error) {
	p, err := loadPlan(c)
	if err != nil {
		return nil, err
	}
	oc := &cli.Outcome{Profile: "compare"}
	var rows [][]string
	byKind := map[string]map[string]int{}
	for _, s := range p.Active() {
		src := walk.Walk(c, s.Source, walkOpts())
		dst := walk.Walk(c, s.Dest, walkOpts())
		k := map[string]int{}
		for _, d := range walk.Compare(src, dst) {
			k[d.Kind]++
			if len(rows) < 100000 {
				rows = append(rows, []string{s.Name, d.Kind, d.Rel, d.Src, d.Dst})
			}
		}
		byKind[s.Name] = k
		bad := k["missing"] + k["size"] + k["type"] + k["acl"]
		if bad > 0 {
			oc.Findings = append(oc.Findings, suite.Finding{ID: "compare.diff." + s.Name, Severity: suite.SevHigh, Ref: "artefacts/ecarts.csv",
				Title: t3(fmt.Sprintf("%s : %d manquant(s), %d taille(s), %d ACL différente(s)", s.Name, k["missing"], k["size"], k["acl"]),
					fmt.Sprintf("%s: %d ontbrekend, %d grootte(s), %d andere ACL('s)", s.Name, k["missing"], k["size"], k["acl"]),
					fmt.Sprintf("%s: %d missing, %d size(s), %d ACL difference(s)", s.Name, k["missing"], k["size"], k["acl"]))})
		} else if k["time"]+k["extra"] > 0 {
			oc.Findings = append(oc.Findings, suite.Finding{ID: "compare.minor." + s.Name, Severity: suite.SevLow, Ref: "artefacts/ecarts.csv",
				Title: t3(fmt.Sprintf("%s : %d date(s) différente(s), %d élément(s) en plus sur la destination", s.Name, k["time"], k["extra"]),
					fmt.Sprintf("%s: %d andere datum/data, %d extra item(s)", s.Name, k["time"], k["extra"]),
					fmt.Sprintf("%s: %d date difference(s), %d extra item(s)", s.Name, k["time"], k["extra"]))})
		}
		if len(src.Errors)+len(dst.Errors) > 0 {
			oc.Gaps = append(oc.Gaps, suite.Gap{Reason: suite.GapUnavailable, Impact: t3(fmt.Sprintf("%s : %d élément(s) illisible(s)", s.Name, len(src.Errors)+len(dst.Errors)), fmt.Sprintf("%s: %d onleesbare item(s)", s.Name, len(src.Errors)+len(dst.Errors)), fmt.Sprintf("%s: %d unreadable item(s)", s.Name, len(src.Errors)+len(dst.Errors)))})
		}
	}
	if len(rows) > 0 {
		writeCSV(c, "ecarts.csv", []string{"partage", "type", "chemin", "source", "destination"}, rows)
	}
	oc.Data = byKind
	oc.Status = suite.StatusOK
	for _, f := range oc.Findings {
		if f.Severity == suite.SevHigh {
			oc.Status = suite.StatusFail
		} else if oc.Status == suite.StatusOK {
			oc.Status = suite.StatusWarn
		}
	}
	if oc.Status == suite.StatusOK && len(oc.Gaps) > 0 {
		oc.Status = suite.StatusWarn
	}
	oc.Summary = []suite.Text{t3(fmt.Sprintf("%d écart(s) relevé(s) sur %d partage(s).", len(rows), len(p.Active())), fmt.Sprintf("%d verschil(len) op %d share(s).", len(rows), len(p.Active())), fmt.Sprintf("%d difference(s) across %d share(s).", len(rows), len(p.Active())))}
	oc.Report = compareDoc(byKind)
	return oc, nil
}

// change est une modification de bascule, avec ce qu'il faut pour l'annuler.
type change struct {
	Kind   string `json:"kind"` // created | source-sddl
	Server string `json:"server,omitempty"`
	Name   string `json:"name"`
	SDDL   string `json:"sddl,omitempty"` // descripteur d'origine (source-sddl)
}

func saveChanges(c *cli.Context, ch []change) error {
	p, err := c.Out.Artefact(stateFile)
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(ch, "", "  ")
	return os.WriteFile(p, b, 0o600)
}

func runCutover(c *cli.Context) (*cli.Outcome, error) {
	p, err := loadPlan(c)
	if err != nil {
		return nil, err
	}
	api := shares()
	var done []change
	pl := safety.New("brouette", "Bascule des partages")
	for _, s := range p.Active() {
		s := s
		name := s.DestShare
		if name == "" {
			name = s.Name
		}
		pl.Add(safety.Action{ID: "partage." + name, Description: "Créer le partage " + name + " sur ce serveur", Target: s.Dest, NeedsAdmin: true,
			Run: func(context.Context) error {
				if _, err := api.Get("", name); err == nil {
					return fmt.Errorf("le partage %s existe déjà sur ce serveur", name)
				}
				if err := api.Create("", share.Share{Name: name, Path: s.Dest, Remark: s.Remark, SDDL: s.ShareSDDL}); err != nil {
					return err
				}
				done = append(done, change{Kind: "created", Name: name})
				return saveChanges(c, done)
			}})
		if c.Opts.Bool("source-readonly") {
			srv, sname := splitUNC(s.Source)
			if srv == "" || sname == "" {
				continue
			}
			pl.Add(safety.Action{ID: "lecture-seule." + s.Name, Description: "Passer le partage source " + s.Source + " en lecture seule", Target: s.Source, NeedsAdmin: true,
				Run: func(context.Context) error {
					cur, err := api.Get(srv, sname)
					if err != nil {
						return err
					}
					if cur.SDDL == "" {
						return errors.New("descripteur du partage source illisible")
					}
					if err := api.SetSDDL(srv, sname, sddl.ReadOnly(cur.SDDL)); err != nil {
						return err
					}
					done = append(done, change{Kind: "source-sddl", Server: srv, Name: sname, SDDL: cur.SDDL})
					return saveChanges(c, done)
				}})
		}
	}
	res, runErr := safety.Execute(c, pl, confirmApply(c), nil)
	oc := &cli.Outcome{Profile: "bascule", Journal: res.Entries, Data: done}
	if errors.Is(runErr, safety.ErrRefused) {
		oc.Text = res.Summary.Text()
		oc.Summary = []suite.Text{t3(fmt.Sprintf("Simulation : %d opération(s) de bascule (relancer avec --apply).", len(pl.Actions)), fmt.Sprintf("Simulatie: %d overschakelingsbewerking(en).", len(pl.Actions)), fmt.Sprintf("Simulation: %d cutover operation(s).", len(pl.Actions)))}
		return oc, nil
	}
	if res.Failed > 0 {
		oc.Status = suite.StatusFail
		oc.Findings = append(oc.Findings, suite.Finding{ID: "cutover.failed", Severity: suite.SevHigh,
			Title: t3("Bascule interrompue : "+errText(runErr)+" (annulation : brouette undo <ce dossier> --apply).", "Overschakeling onderbroken: "+errText(runErr), "Cutover interrupted: "+errText(runErr))})
	}
	oc.Summary = []suite.Text{t3(fmt.Sprintf("%d opération(s) faite(s). Penser aux lecteurs mappés, GPO et alias DNS (hors outil).", res.Done), fmt.Sprintf("%d bewerking(en) uitgevoerd. Denk aan gekoppelde stations, GPO's en DNS-aliassen.", res.Done), fmt.Sprintf("%d operation(s) done. Remember mapped drives, GPOs and DNS aliases.", res.Done))}
	return oc, nil
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func runUndo(c *cli.Context) (*cli.Outcome, error) {
	if len(c.Opts.Args) != 1 {
		return nil, errors.New("dossier d'une exécution « brouette bascule » attendu")
	}
	b, err := os.ReadFile(filepath.Join(c.Opts.Args[0], "artefacts", stateFile))
	if err != nil {
		return nil, fmt.Errorf("état de bascule introuvable : %w", err)
	}
	var chs []change
	if err := json.Unmarshal(b, &chs); err != nil {
		return nil, err
	}
	api := shares()
	pl := safety.New("brouette", "Annulation de la bascule")
	pl.StopOnError = false
	for i := len(chs) - 1; i >= 0; i-- {
		ch := chs[i]
		switch ch.Kind {
		case "created":
			pl.Add(safety.Action{ID: "retirer." + ch.Name, Description: "Retirer le partage " + ch.Name + " (les fichiers restent)", Target: ch.Name, NeedsAdmin: true,
				Run: func(context.Context) error { return api.Delete("", ch.Name) }})
		case "source-sddl":
			pl.Add(safety.Action{ID: "droits." + ch.Name, Description: "Rétablir les droits du partage source " + ch.Server + `\` + ch.Name, Target: ch.SDDL, NeedsAdmin: true,
				Run: func(context.Context) error { return api.SetSDDL(ch.Server, ch.Name, ch.SDDL) }})
		}
	}
	res, runErr := safety.Execute(c, pl, confirmApply(c), nil)
	oc := &cli.Outcome{Profile: "undo", Journal: res.Entries, Text: res.Summary.Text()}
	if errors.Is(runErr, safety.ErrRefused) {
		oc.Summary = []suite.Text{t3(fmt.Sprintf("Simulation : %d opération(s) d'annulation.", len(pl.Actions)), fmt.Sprintf("Simulatie: %d bewerking(en).", len(pl.Actions)), fmt.Sprintf("Simulation: %d undo operation(s).", len(pl.Actions)))}
		return oc, nil
	}
	if res.Failed > 0 {
		oc.Status = suite.StatusFail
	}
	oc.Summary = []suite.Text{t3(fmt.Sprintf("%d opération(s) annulée(s), %d échec(s).", res.Done, res.Failed), fmt.Sprintf("%d ongedaan, %d mislukt.", res.Done, res.Failed), fmt.Sprintf("%d undone, %d failed.", res.Done, res.Failed))}
	return oc, nil
}

func main() { os.Exit(newTool().Main(os.Args[1:])) }
