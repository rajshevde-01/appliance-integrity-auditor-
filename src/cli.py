import click
from rich.console import Console
from rich.table import Table
from src.core import AuditEngine
import os

console = Console()

@click.group()
def main():
    pass

@main.command()
@click.option('--path', required=True, help='Path to appliance logs/config')
@click.option('--type', required=True, type=click.Choice(['zyxel', 'zoho_sdp', 'zoho_dc']), help='Appliance type')
@click.option('--config', default='config.example.yaml', help='Path to config.yaml')
def scan(path, type, config):
    engine = AuditEngine(config)
    console.print(f"[bold blue]Starting scan on {path} for {type}...[/bold blue]")
    
    if os.path.isdir(path):
        for root, _, files in os.walk(path):
            for file in files:
                engine.scan_file(os.path.join(root, file), type)
    else:
        engine.scan_file(path, type)

    results = engine.get_results()
    if not results:
        console.print("[green]No artifacts found.[/green]")
        return

    table = Table(title="Audit Findings")
    table.add_column("CVE", style="cyan")
    table.add_column("Severity", style="magenta")
    table.add_column("Description", style="white")
    table.add_column("File", style="yellow")

    for f in results:
        table.add_row(f.cve_id, f.severity, f.description, os.path.basename(f.file_path))
    
    console.print(table)

if __name__ == "__main__":
    main()