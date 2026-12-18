package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/storage"
)

var (
	backupOutput   string
	pruneOlderThan time.Duration
	pruneYes       bool
)

var backupCmd = &cobra.Command{
	Use:   "backup",
	Short: "Create a verified, owner-only snapshot of the workspace database",
	Long: `Runs SQLite integrity_check and writes a consistent snapshot using VACUUM INTO.
The default destination is $PWNTERM_HOME/backups/platform-<timestamp>.db.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		layout := storage.Current()
		if _, err := os.Stat(layout.PlatformFile); err != nil {
			if os.IsNotExist(err) {
				return fmt.Errorf("no workspace database found at %s; run a task first", layout.PlatformFile)
			}
			return err
		}
		store, err := platform.Open(layout.PlatformFile)
		if err != nil {
			return err
		}
		defer store.Close()
		if err := store.IntegrityCheck(context.Background()); err != nil {
			return err
		}
		dest := backupOutput
		if dest == "" {
			dest = filepath.Join(layout.Home, "backups", fmt.Sprintf("platform-%s.db", time.Now().Format("20060102-150405")))
		}
		if err := store.Backup(context.Background(), dest); err != nil {
			return err
		}
		info, _ := os.Stat(dest)
		size := int64(0)
		if info != nil {
			size = info.Size()
		}
		fmt.Printf("Backup written to %s (%d bytes; integrity_check: ok)\n", dest, size)
		return nil
	},
}

var pruneCmd = &cobra.Command{
	Use:   "prune",
	Short: "Delete old terminal tasks (done/failed/stopped) and their dependent data",
	Long: `Retention cleanup for completed/failed/stopped tasks older than --older-than.
Defaults to a dry run; pass --yes to delete. Deleted tasks remove findings, evidence,
traffic, artifacts (and unreferenced blobs), comments, runtimes bindings and more.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if pruneOlderThan <= 0 {
			return fmt.Errorf("--older-than must be a positive duration (for example 720h or 720h for 30 days)")
		}
		layout := storage.Current()
		if _, err := os.Stat(layout.PlatformFile); err != nil {
			if os.IsNotExist(err) {
				return fmt.Errorf("no workspace database found at %s", layout.PlatformFile)
			}
			return err
		}
		store, err := platform.Open(layout.PlatformFile)
		if err != nil {
			return err
		}
		defer store.Close()
		before := time.Now().Add(-pruneOlderThan)
		ids, err := store.PruneTerminalTasks(context.Background(), before, !pruneYes)
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			fmt.Printf("No terminal tasks older than %s.\n", pruneOlderThan)
			return nil
		}
		for _, id := range ids {
			fmt.Println(id)
		}
		if pruneYes {
			fmt.Printf("Pruned %d terminal task(s) older than %s.\n", len(ids), pruneOlderThan)
		} else {
			fmt.Printf("Dry run: %d terminal task(s) older than %s would be deleted. Re-run with --yes to delete.\n", len(ids), pruneOlderThan)
		}
		return nil
	},
}

func init() {
	backupCmd.Flags().StringVar(&backupOutput, "output", "", "destination .db path (default: $PWNTERM_HOME/backups/platform-<timestamp>.db)")
	pruneCmd.Flags().DurationVar(&pruneOlderThan, "older-than", 720*time.Hour, "delete terminal tasks older than this duration (e.g. 720h)")
	pruneCmd.Flags().BoolVar(&pruneYes, "yes", false, "actually delete; without this flag prune is a dry run")
	rootCmd.AddCommand(backupCmd, pruneCmd)
}
