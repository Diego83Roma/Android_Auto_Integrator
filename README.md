# Android Auto Integrator

Repository inizializzata per il progetto Android Auto Integrator.

## Stato della base

La base di lavoro selezionata è la sorgente 0.5.0, derivata dalla 0.4.0. La 0.3.0 viene conservata come riferimento storico.

La 0.5.0 contiene già l'interfaccia Android, il supporto iniziale agli archivi APK/split, il percorso di installazione tramite PackageInstaller/Shizuku, un profilo preliminare delle capacità Android Auto (Media, Projection, Car App e MediaProjection) e i contratti iniziali del flusso di riparazione.

**Nota:** questa base non è ancora un integratore automatico completo. La classificazione e il workflow sono preliminari; non dichiarano compatibilità Projection né applicano patch autonome verificate.

## Build

La compilazione debug verrà eseguita da GitHub Actions. Un APK sarà distribuito solo dopo una build riuscita e una verifica dell'artefatto.
