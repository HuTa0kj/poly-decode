package runner

import (
	"fmt"
	"os"

	"github.com/projectdiscovery/gologger"
)

func ShowBanner() {
	gologger.Print().Msgf(`
    ____        __      ____                      __   
   / __ \____  / /_  __/ __ \___  _________  ____/ /__ 
  / /_/ / __ \/ / / / / / / / _ \/ ___/ __ \/ __  / _ \
 / ____/ /_/ / / /_/ / /_/ /  __/ /__/ /_/ / /_/ /  __/
/_/    \____/_/\__, /_____/\___/\___/\____/\__,_/\___/ 
              /____/                                       %s`, Version)
	fmt.Fprintln(os.Stderr)
}
