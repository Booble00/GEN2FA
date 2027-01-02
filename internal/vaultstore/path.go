package vaultstore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var (
	ErrInvalidPath  = errors.New("ruta de almacenamiento no válida")
	ErrUnsafePath   = errors.New("la ruta contiene un enlace simbólico o punto de reanálisis")
	ErrNotDirectory = errors.New("un componente de la ruta no es un directorio")
)

// ValidatePath rejects symbolic links and reparse points in every existing
// component. Missing trailing components are allowed for future creation.
func ValidatePath(path string) error {
	if strings.TrimSpace(path) == "" {
		return ErrInvalidPath
	}

	absolute, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolver ruta: %w", err)
	}

	volume := filepath.VolumeName(absolute)
	remainder := strings.TrimLeft(absolute[len(volume):], `/\`)

	current := volume + string(filepath.Separator)
	if volume == "" {
		current = string(filepath.Separator)
	}

	components := strings.FieldsFunc(remainder, func(r rune) bool {
		return r == '/' || r == '\\'
	})

	for i, component := range components {
		current = filepath.Join(current, component)

		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("inspeccionar componente %q: %w", current, err)
		}

		reparse, err := hasReparsePoint(current, info)
		if err != nil {
			return fmt.Errorf("comprobar punto de reanálisis %q: %w", current, err)
		}
		if reparse {
			return fmt.Errorf("%w: %s", ErrUnsafePath, current)
		}

		if i < len(components)-1 && !info.IsDir() {
			return fmt.Errorf("%w: %s", ErrNotDirectory, current)
		}
	}

	return nil
}
